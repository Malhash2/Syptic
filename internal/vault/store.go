package vault

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
)

// Save serializes secrets, encrypts them, and atomically writes the vault
// to path with mode 0600. A nil slice is stored as an empty JSON array.
func Save(secrets []Secret, key [keySize]byte, path string) error {
	if secrets == nil {
		secrets = []Secret{}
	}

	plaintext, err := json.Marshal(secrets)
	if err != nil {
		return fmt.Errorf("vault: marshal: %w", err)
	}

	blob, err := Encrypt(plaintext, key)
	if err != nil {
		return err
	}

	return writeFileAtomic(path, blob)
}

// writeFileAtomic writes data to a temp file in path's directory, then renames
// it into place. The temp file is created with owner read/write only
// (rw-------) permissions.
func writeFileAtomic(path string, data []byte) error {
	dir := filepath.Dir(path)
	tmp, err := os.CreateTemp(dir, ".syptic-*")
	if err != nil {
		return fmt.Errorf("vault: create temp file: %w", err)
	}
	tmpName := tmp.Name()

	cleanup := func() {
		tmp.Close()
		os.Remove(tmpName)
	}

	if _, err := tmp.Write(data); err != nil {
		cleanup()
		return fmt.Errorf("vault: write temp file: %w", err)
	}
	if err := tmp.Close(); err != nil {
		os.Remove(tmpName)
		return fmt.Errorf("vault: close temp file: %w", err)
	}
	if err := os.Rename(tmpName, path); err != nil {
		os.Remove(tmpName)
		return fmt.Errorf("vault: rename temp file: %w", err)
	}
	return nil
}

// Load reads the vault at path, decrypts it, and decodes the secrets.
// A missing file returns the underlying os error. Decryption failures
// return ErrDecrypt; malformed decrypted JSON returns ErrCorrupt.
func Load(key [keySize]byte, path string) ([]Secret, error) {
	blob, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}

	plaintext, err := Decrypt(blob, key)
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
