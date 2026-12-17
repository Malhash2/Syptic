package vault

import (
	"bytes"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"reflect"
	"runtime"
	"testing"
)

const (
	testPassphrase  = "correct horse battery staple"
	testPassphrase2 = "a brand new passphrase 42"
)

func readEnvelopeFile(t *testing.T, path string) envelope {
	t.Helper()
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("ReadFile: %v", err)
	}
	var env envelope
	if err := json.Unmarshal(data, &env); err != nil {
		t.Fatalf("Unmarshal envelope: %v", err)
	}
	return env
}

func writeEnvelopeFile(t *testing.T, path string, env envelope) {
	t.Helper()
	data, err := json.Marshal(env)
	if err != nil {
		t.Fatalf("Marshal envelope: %v", err)
	}
	if err := os.WriteFile(path, data, 0o600); err != nil {
		t.Fatalf("WriteFile: %v", err)
	}
}

func TestInitCreatesPrivateVault(t *testing.T) {
	path := filepath.Join(t.TempDir(), "syptic", "vault")
	if err := Init(testPassphrase, path); err != nil {
		t.Fatalf("Init: %v", err)
	}

	if runtime.GOOS != "windows" {
		dirInfo, err := os.Stat(filepath.Dir(path))
		if err != nil {
			t.Fatalf("Stat dir: %v", err)
		}
		if got, want := dirInfo.Mode().Perm(), os.FileMode(0o700); got != want {
			t.Fatalf("dir permissions = %o, want %o", got, want)
		}
		fileInfo, err := os.Stat(path)
		if err != nil {
			t.Fatalf("Stat file: %v", err)
		}
		if got, want := fileInfo.Mode().Perm(), os.FileMode(0o600); got != want {
			t.Fatalf("file permissions = %o, want %o", got, want)
		}
	}

	env := readEnvelopeFile(t, path)
	if env.Version != 1 {
		t.Errorf("version = %d, want 1", env.Version)
	}
	if env.KDF.Name != "argon2id" {
		t.Errorf("kdf name = %q, want argon2id", env.KDF.Name)
	}
	if got, want := len(env.KDF.Salt), 16; got != want {
		t.Errorf("salt length = %d, want %d", got, want)
	}
	if env.KDF.Time != 3 || env.KDF.MemoryKiB != 32*1024 || env.KDF.Threads != 2 {
		t.Errorf("kdf params = %+v, want time=3 memory_kib=%d threads=2", env.KDF, 32*1024)
	}
	if got, want := len(env.WrappedKey), nonceSize+masterKeySize+16; got != want {
		t.Errorf("wrapped key length = %d, want %d", got, want)
	}

	v, err := Open(testPassphrase, path)
	if err != nil {
		t.Fatalf("Open: %v", err)
	}
	secrets, err := v.Secrets()
	if err != nil {
		t.Fatalf("Secrets: %v", err)
	}
	if secrets == nil || len(secrets) != 0 {
		t.Fatalf("Secrets = %#v, want empty non-nil slice", secrets)
	}

	leftovers, err := filepath.Glob(filepath.Join(filepath.Dir(path), ".syptic-*"))
	if err != nil {
		t.Fatalf("Glob: %v", err)
	}
	if len(leftovers) != 0 {
		t.Fatalf("Init left temp files behind: %v", leftovers)
	}
}

func TestInitRefusesExistingVault(t *testing.T) {
	path := filepath.Join(t.TempDir(), "vault")
	if err := Init(testPassphrase, path); err != nil {
		t.Fatalf("Init initial: %v", err)
	}
	before, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("ReadFile: %v", err)
	}

	err = Init(testPassphrase2, path)
	if !errors.Is(err, ErrVaultExists) {
		t.Fatalf("Init existing = %v, want ErrVaultExists", err)
	}

	after, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("ReadFile after: %v", err)
	}
	if !bytes.Equal(before, after) {
		t.Fatal("Init overwrote an existing vault")
	}

	if _, err := Open(testPassphrase, path); err != nil {
		t.Fatalf("Open original passphrase: %v", err)
	}
}

func TestInitRejectsWeakPassphrase(t *testing.T) {
	cases := []struct {
		name       string
		passphrase string
	}{
		{name: "too short", passphrase: "short"},
		{name: "common", passphrase: "password1"},
		{name: "common case insensitive", passphrase: "PASSWORD1"},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			path := filepath.Join(t.TempDir(), "vault")
			err := Init(tc.passphrase, path)
			if !errors.Is(err, ErrWeakPassphrase) {
				t.Fatalf("Init(%q) = %v, want ErrWeakPassphrase", tc.passphrase, err)
			}
			if _, statErr := os.Stat(path); !errors.Is(statErr, os.ErrNotExist) {
				t.Fatalf("Init created vault despite weak passphrase (stat err = %v)", statErr)
			}
		})
	}
}

func TestVaultSaveSecretsRoundTrip(t *testing.T) {
	path := filepath.Join(t.TempDir(), "vault")
	if err := Init(testPassphrase, path); err != nil {
		t.Fatalf("Init: %v", err)
	}

	v, err := Open(testPassphrase, path)
	if err != nil {
		t.Fatalf("Open: %v", err)
	}
	want := sampleSecrets()
	if err := v.Save(want); err != nil {
		t.Fatalf("Save: %v", err)
	}

	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("ReadFile: %v", err)
	}
	for _, leak := range []string{"DATABASE_URL", "super-secret-value", "postgres://"} {
		if bytes.Contains(raw, []byte(leak)) {
			t.Errorf("vault file contains plaintext %q", leak)
		}
	}

	v2, err := Open(testPassphrase, path)
	if err != nil {
		t.Fatalf("Open after Save: %v", err)
	}
	got, err := v2.Secrets()
	if err != nil {
		t.Fatalf("Secrets: %v", err)
	}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("Secrets mismatch:\n got %+v\nwant %+v", got, want)
	}
}

func TestVaultOpenWrongPassphrase(t *testing.T) {
	path := filepath.Join(t.TempDir(), "vault")
	if err := Init(testPassphrase, path); err != nil {
		t.Fatalf("Init: %v", err)
	}

	_, err := Open("definitely wrong passphrase", path)
	if !errors.Is(err, ErrDecrypt) {
		t.Fatalf("Open wrong passphrase = %v, want ErrDecrypt", err)
	}
}

func TestVaultChangePassphraseRewrapsOnly(t *testing.T) {
	path := filepath.Join(t.TempDir(), "vault")
	if err := Init(testPassphrase, path); err != nil {
		t.Fatalf("Init: %v", err)
	}

	v, err := Open(testPassphrase, path)
	if err != nil {
		t.Fatalf("Open: %v", err)
	}
	want := sampleSecrets()
	if err := v.Save(want); err != nil {
		t.Fatalf("Save: %v", err)
	}
	before := readEnvelopeFile(t, path)

	if err := v.ChangePassphrase(testPassphrase2); err != nil {
		t.Fatalf("ChangePassphrase: %v", err)
	}
	after := readEnvelopeFile(t, path)

	if !bytes.Equal(before.Body, after.Body) {
		t.Fatal("ChangePassphrase rewrote encrypted body, want body untouched")
	}
	if bytes.Equal(before.KDF.Salt, after.KDF.Salt) {
		t.Fatal("ChangePassphrase reused salt")
	}
	if bytes.Equal(before.WrappedKey, after.WrappedKey) {
		t.Fatal("ChangePassphrase reused wrapped key")
	}

	if _, err := Open(testPassphrase, path); !errors.Is(err, ErrDecrypt) {
		t.Fatalf("Open old passphrase = %v, want ErrDecrypt", err)
	}

	v2, err := Open(testPassphrase2, path)
	if err != nil {
		t.Fatalf("Open new passphrase: %v", err)
	}
	got, err := v2.Secrets()
	if err != nil {
		t.Fatalf("Secrets: %v", err)
	}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("Secrets mismatch:\n got %+v\nwant %+v", got, want)
	}

	if err := v2.Save(want[:1]); err != nil {
		t.Fatalf("Save after ChangePassphrase: %v", err)
	}
	v3, err := Open(testPassphrase2, path)
	if err != nil {
		t.Fatalf("Open after Save with new passphrase: %v", err)
	}
	got, err = v3.Secrets()
	if err != nil {
		t.Fatalf("Secrets after Save: %v", err)
	}
	if !reflect.DeepEqual(got, want[:1]) {
		t.Fatalf("Secrets after Save mismatch:\n got %+v\nwant %+v", got, want[:1])
	}
}

func TestVaultChangePassphraseRejectsWeak(t *testing.T) {
	path := filepath.Join(t.TempDir(), "vault")
	if err := Init(testPassphrase, path); err != nil {
		t.Fatalf("Init: %v", err)
	}
	v, err := Open(testPassphrase, path)
	if err != nil {
		t.Fatalf("Open: %v", err)
	}

	err = v.ChangePassphrase("password1")
	if !errors.Is(err, ErrWeakPassphrase) {
		t.Fatalf("ChangePassphrase weak = %v, want ErrWeakPassphrase", err)
	}
	if _, err := Open(testPassphrase, path); err != nil {
		t.Fatalf("Open original passphrase after rejected change: %v", err)
	}
}

func TestVaultOpenMissingFile(t *testing.T) {
	path := filepath.Join(t.TempDir(), "nope")
	_, err := Open(testPassphrase, path)
	if !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("Open missing = %v, want os.ErrNotExist", err)
	}
}

func TestVaultOpenCorruptHeader(t *testing.T) {
	path := filepath.Join(t.TempDir(), "vault")
	if err := Init(testPassphrase, path); err != nil {
		t.Fatalf("Init: %v", err)
	}
	valid := readEnvelopeFile(t, path)

	cases := []struct {
		name   string
		mutate func(*envelope)
		raw    []byte
	}{
		{name: "invalid json", raw: []byte("not json")},
		{name: "unsupported version", mutate: func(e *envelope) { e.Version = 2 }},
		{name: "unsupported kdf", mutate: func(e *envelope) { e.KDF.Name = "scrypt" }},
		{name: "short salt", mutate: func(e *envelope) { e.KDF.Salt = e.KDF.Salt[:8] }},
		{name: "memory too high", mutate: func(e *envelope) { e.KDF.MemoryKiB = maxMemoryKiB + 1 }},
		{name: "memory too low", mutate: func(e *envelope) { e.KDF.MemoryKiB = minMemoryKiB - 1 }},
		{name: "time too high", mutate: func(e *envelope) { e.KDF.Time = maxTime + 1 }},
		{name: "time zero", mutate: func(e *envelope) { e.KDF.Time = 0 }},
		{name: "threads too high", mutate: func(e *envelope) { e.KDF.Threads = maxThreads + 1 }},
		{name: "threads zero", mutate: func(e *envelope) { e.KDF.Threads = 0 }},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if tc.raw != nil {
				if err := os.WriteFile(path, tc.raw, 0o600); err != nil {
					t.Fatalf("WriteFile: %v", err)
				}
			} else {
				env := cloneEnvelope(t, valid)
				tc.mutate(&env)
				writeEnvelopeFile(t, path, env)
			}
			_, err := Open(testPassphrase, path)
			if !errors.Is(err, ErrCorrupt) {
				t.Fatalf("Open corrupt header = %v, want ErrCorrupt", err)
			}
		})
	}
}

func TestVaultOpenTamperedEnvelope(t *testing.T) {
	path := filepath.Join(t.TempDir(), "vault")
	if err := Init(testPassphrase, path); err != nil {
		t.Fatalf("Init: %v", err)
	}
	valid := readEnvelopeFile(t, path)

	cases := []struct {
		name   string
		mutate func(*envelope)
	}{
		{
			name: "salt changed",
			mutate: func(e *envelope) {
				e.KDF.Salt[0] ^= 0xff
			},
		},
		{
			name: "kdf params changed in bounds",
			mutate: func(e *envelope) {
				e.KDF.Time = 2
			},
		},
		{
			name: "wrapped key changed",
			mutate: func(e *envelope) {
				e.WrappedKey[len(e.WrappedKey)-1] ^= 0xff
			},
		},
		{
			name: "body changed",
			mutate: func(e *envelope) {
				e.Body[len(e.Body)-1] ^= 0xff
			},
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			env := cloneEnvelope(t, valid)
			tc.mutate(&env)
			writeEnvelopeFile(t, path, env)

			_, err := Open(testPassphrase, path)
			if !errors.Is(err, ErrDecrypt) {
				t.Fatalf("Open tampered envelope = %v, want ErrDecrypt", err)
			}
		})
	}
}

func TestVaultSecretsCorruptBodyJSON(t *testing.T) {
	path := filepath.Join(t.TempDir(), "vault")
	if err := Init(testPassphrase, path); err != nil {
		t.Fatalf("Init: %v", err)
	}

	// Replace the body with validly authenticated but non-JSON plaintext.
	v, err := Open(testPassphrase, path)
	if err != nil {
		t.Fatalf("Open: %v", err)
	}
	badBody, err := Encrypt([]byte("not json"), v.masterKey)
	if err != nil {
		t.Fatalf("Encrypt: %v", err)
	}
	env := readEnvelopeFile(t, path)
	env.Body = badBody
	writeEnvelopeFile(t, path, env)

	v2, err := Open(testPassphrase, path)
	if err != nil {
		t.Fatalf("Open with validly encrypted bad JSON body: %v", err)
	}
	if _, err := v2.Secrets(); !errors.Is(err, ErrCorrupt) {
		t.Fatalf("Secrets corrupt JSON = %v, want ErrCorrupt", err)
	}
}

func cloneEnvelope(t *testing.T, src envelope) envelope {
	t.Helper()
	data, err := json.Marshal(src)
	if err != nil {
		t.Fatalf("Marshal clone: %v", err)
	}
	var dst envelope
	if err := json.Unmarshal(data, &dst); err != nil {
		t.Fatalf("Unmarshal clone: %v", err)
	}
	return dst
}
