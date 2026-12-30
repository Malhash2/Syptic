package vault

import (
	"crypto/rand"
	_ "embed"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"unicode/utf8"

	"golang.org/x/crypto/argon2"
)

const (
	envelopeVersion = 1
	kdfArgon2id     = "argon2id"
	saltSize        = 16
	masterKeySize   = keySize

	defaultMemoryKiB uint32 = 32 * 1024 // 32 MiB
	defaultTime      uint32 = 3
	defaultThreads   uint8  = 2

	// Upper bounds prevent a tampered header from requesting an
	// unreasonably expensive KDF run on unlock.
	minMemoryKiB uint32 = 8 * 1024
	maxMemoryKiB uint32 = 512 * 1024
	minTime      uint32 = 1
	maxTime      uint32 = 10
	minThreads   uint8  = 1
	maxThreads   uint8  = 16

	minPassphraseLength = 8
)

//go:embed common_passwords.txt
var commonPasswordsData string

var commonPasswords = func() map[string]struct{} {
	lines := strings.Split(commonPasswordsData, "\n")
	set := make(map[string]struct{}, len(lines))
	for _, line := range lines {
		if line != "" {
			set[line] = struct{}{}
		}
	}
	return set
}()

type kdfParams struct {
	Name      string `json:"name"`
	Salt      []byte `json:"salt"`
	Time      uint32 `json:"time"`
	MemoryKiB uint32 `json:"memory_kib"`
	Threads   uint8  `json:"threads"`
}

type envelope struct {
	Version    int       `json:"version"`
	KDF        kdfParams `json:"kdf"`
	WrappedKey []byte    `json:"wrapped_key"`
	Body       []byte    `json:"body"`
}

// Vault is an unlocked vault. It holds the master key in memory and the
// encrypted body last read or written.
type Vault struct {
	path       string
	masterKey  [keySize]byte
	kdf        kdfParams
	wrappedKey []byte
	body       []byte
}

// Validates passphrase, creates a new envelope-encrypted vault at path, and
// refuses to overwrite an existing vault. Creates the parent directory with
// owner read/write/enter only (rwx------) permissions and the vault file with
// owner read/write only (rw-------) permissions.
func Init(passphrase, path string) error {
	if err := validatePassphrase(passphrase); err != nil {
		return err
	}

	if _, err := os.Stat(path); err == nil {
		return fmt.Errorf("%w: %s", ErrVaultExists, path)
	} else if !errors.Is(err, os.ErrNotExist) {
		return fmt.Errorf("vault: stat vault path: %w", err)
	}

	dir := filepath.Dir(path)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return fmt.Errorf("vault: create vault directory: %w", err)
	}
	// Tighten an existing directory too, in case it was created with looser
	// permissions before Syptic owned it.
	if err := os.Chmod(dir, 0o700); err != nil {
		return fmt.Errorf("vault: set vault directory permissions: %w", err)
	}

	salt, err := randomBytes(saltSize)
	if err != nil {
		return err
	}
	params := defaultKDFParams(salt)

	var masterKey [keySize]byte
	if _, err := rand.Read(masterKey[:]); err != nil {
		return fmt.Errorf("vault: generate master key: %w", err)
	}

	kek := deriveKEK(passphrase, params)
	wrappedKey, err := encryptWithAAD(masterKey[:], kek, wrapAAD(envelopeVersion, params))
	if err != nil {
		return err
	}

	plaintext, err := json.Marshal([]Secret{})
	if err != nil {
		return fmt.Errorf("vault: marshal: %w", err)
	}
	body, err := Encrypt(plaintext, masterKey)
	if err != nil {
		return err
	}

	env := envelope{
		Version:    envelopeVersion,
		KDF:        params,
		WrappedKey: wrappedKey,
		Body:       body,
	}
	return writeEnvelope(path, env)
}

// Unlocks the vault at path using passphrase and verifies the body before
// returning it. A wrong passphrase returns ErrDecrypt. Malformed headers or
// unsupported versions return ErrCorrupt.
func Open(passphrase, path string) (*Vault, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}

	var env envelope
	if err := json.Unmarshal(data, &env); err != nil {
		return nil, fmt.Errorf("%w: %v", ErrCorrupt, err)
	}
	if err := validateEnvelope(&env); err != nil {
		return nil, err
	}

	kek := deriveKEK(passphrase, env.KDF)
	masterBytes, err := decryptWithAAD(env.WrappedKey, kek, wrapAAD(env.Version, env.KDF))
	if err != nil {
		return nil, err
	}
	if len(masterBytes) != masterKeySize {
		clear(masterBytes)
		return nil, fmt.Errorf("%w: invalid wrapped key length", ErrCorrupt)
	}

	var masterKey [keySize]byte
	copy(masterKey[:], masterBytes)
	clear(masterBytes)

	// Verify the body authenticates under the master key before returning an
	// unlocked vault, so tampering is caught at Open rather than at first use.
	if _, err := Decrypt(env.Body, masterKey); err != nil {
		return nil, err
	}

	return &Vault{
		path:       path,
		masterKey:  masterKey,
		kdf:        env.KDF,
		wrappedKey: env.WrappedKey,
		body:       env.Body,
	}, nil
}

// Decrypts and returns the secrets stored in the vault's current body.
func (v *Vault) Secrets() ([]Secret, error) {
	plaintext, err := Decrypt(v.body, v.masterKey)
	if err != nil {
		return nil, err
	}

	var secrets []Secret
	if err := json.Unmarshal(plaintext, &secrets); err != nil {
		return nil, fmt.Errorf("%w: %v", ErrCorrupt, err)
	}
	if secrets == nil {
		secrets = []Secret{}
	}
	return secrets, nil
}

// Serializes secrets, encrypts them under the vault's master key, and
// atomically rewrites the vault body at the stored path. Preserves the current
// passphrase wrap.
func (v *Vault) Save(secrets []Secret) error {
	if secrets == nil {
		secrets = []Secret{}
	}

	plaintext, err := json.Marshal(secrets)
	if err != nil {
		return fmt.Errorf("vault: marshal: %w", err)
	}
	body, err := Encrypt(plaintext, v.masterKey)
	if err != nil {
		return err
	}

	env := envelope{
		Version:    envelopeVersion,
		KDF:        v.kdf,
		WrappedKey: v.wrappedKey,
		Body:       body,
	}
	if err := writeEnvelope(v.path, env); err != nil {
		return err
	}
	v.body = body
	return nil
}

// Validates newPassphrase, re-wraps the master key under it, and writes the
// updated envelope to the vault path. The encrypted body is left untouched.
func (v *Vault) ChangePassphrase(newPassphrase string) error {
	if err := validatePassphrase(newPassphrase); err != nil {
		return err
	}

	salt, err := randomBytes(saltSize)
	if err != nil {
		return err
	}
	params := defaultKDFParams(salt)
	kek := deriveKEK(newPassphrase, params)

	wrappedKey, err := encryptWithAAD(v.masterKey[:], kek, wrapAAD(envelopeVersion, params))
	if err != nil {
		return err
	}

	env := envelope{
		Version:    envelopeVersion,
		KDF:        params,
		WrappedKey: wrappedKey,
		Body:       v.body,
	}
	if err := writeEnvelope(v.path, env); err != nil {
		return err
	}

	v.kdf = params
	v.wrappedKey = wrappedKey
	return nil
}

// Checks passphrase length and the common-password blocklist. Returns
// ErrWeakPassphrase when either check fails.
func validatePassphrase(passphrase string) error {
	if utf8.RuneCountInString(passphrase) < minPassphraseLength {
		return fmt.Errorf("%w: must be at least %d characters", ErrWeakPassphrase, minPassphraseLength)
	}
	if _, found := commonPasswords[strings.ToLower(passphrase)]; found {
		return fmt.Errorf("%w: too common", ErrWeakPassphrase)
	}
	return nil
}

// Builds default Argon2id parameters using salt as the stored KDF salt.
func defaultKDFParams(salt []byte) kdfParams {
	return kdfParams{
		Name:      kdfArgon2id,
		Salt:      salt,
		Time:      defaultTime,
		MemoryKiB: defaultMemoryKiB,
		Threads:   defaultThreads,
	}
}

// Derives a 32-byte key-encryption key from passphrase using the Argon2id
// parameters in params.
func deriveKEK(passphrase string, params kdfParams) [keySize]byte {
	derived := argon2.IDKey(
		[]byte(passphrase),
		params.Salt,
		params.Time,
		params.MemoryKiB,
		params.Threads,
		keySize,
	)
	var key [keySize]byte
	copy(key[:], derived)
	clear(derived)
	return key
}

// Encodes version and params as JSON for use as AES-GCM associated data when
// wrapping the master key.
func wrapAAD(version int, params kdfParams) []byte {
	// encoding/json is deterministic for this struct shape (fields in declared
	// order, no maps), so the same header always produces the same AAD.
	aad, err := json.Marshal(struct {
		Version int       `json:"version"`
		KDF     kdfParams `json:"kdf"`
	}{
		Version: version,
		KDF:     params,
	})
	if err != nil {
		panic(fmt.Sprintf("vault: invalid AAD struct: %v", err))
	}
	return aad
}

// Checks env version, KDF name, salt length, and KDF bounds. Returns
// ErrCorrupt when any field is invalid or unsupported.
func validateEnvelope(env *envelope) error {
	if env.Version != envelopeVersion {
		return fmt.Errorf("%w: unsupported vault version %d", ErrCorrupt, env.Version)
	}
	if env.KDF.Name != kdfArgon2id {
		return fmt.Errorf("%w: unsupported kdf %q", ErrCorrupt, env.KDF.Name)
	}
	if len(env.KDF.Salt) != saltSize {
		return fmt.Errorf("%w: invalid kdf salt length", ErrCorrupt)
	}
	if env.KDF.MemoryKiB < minMemoryKiB || env.KDF.MemoryKiB > maxMemoryKiB {
		return fmt.Errorf("%w: kdf memory out of bounds", ErrCorrupt)
	}
	if env.KDF.Time < minTime || env.KDF.Time > maxTime {
		return fmt.Errorf("%w: kdf time out of bounds", ErrCorrupt)
	}
	if env.KDF.Threads < minThreads || env.KDF.Threads > maxThreads {
		return fmt.Errorf("%w: kdf threads out of bounds", ErrCorrupt)
	}
	return nil
}

// Returns n cryptographically random bytes from the system random source.
func randomBytes(n int) ([]byte, error) {
	b := make([]byte, n)
	if _, err := rand.Read(b); err != nil {
		return nil, fmt.Errorf("vault: generate random bytes: %w", err)
	}
	return b, nil
}

// Serializes env as JSON and atomically writes it to path.
func writeEnvelope(path string, env envelope) error {
	data, err := json.Marshal(env)
	if err != nil {
		return fmt.Errorf("vault: marshal envelope: %w", err)
	}
	return writeFileAtomic(path, data)
}
