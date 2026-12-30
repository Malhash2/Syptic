package vault

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"fmt"
)

const (
	nonceSize = 12
	keySize   = 32
)

// Encrypts plaintext using key with AES-256-GCM and returns
// [nonce:12][ciphertext + auth tag]. A fresh nonce is generated per call.
func Encrypt(plaintext []byte, key [keySize]byte) ([]byte, error) {
	return encryptWithAAD(plaintext, key, nil)
}

// Encrypts plaintext using key with AES-256-GCM and authenticates aad as
// associated data. Returns [nonce:12][ciphertext + auth tag] with a fresh nonce.
func encryptWithAAD(plaintext []byte, key [keySize]byte, aad []byte) ([]byte, error) {
	block, err := aes.NewCipher(key[:])
	if err != nil {
		return nil, fmt.Errorf("vault: new cipher: %w", err)
	}

	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return nil, fmt.Errorf("vault: new gcm: %w", err)
	}

	nonce := make([]byte, nonceSize)
	if _, err := rand.Read(nonce); err != nil {
		return nil, fmt.Errorf("vault: generate nonce: %w", err)
	}

	// Seal appends ciphertext + 16-byte tag.
	sealed := gcm.Seal(nil, nonce, plaintext, aad)

	out := make([]byte, 0, nonceSize+len(sealed))
	out = append(out, nonce...)
	out = append(out, sealed...)
	return out, nil
}

// Decrypts blob using key. Failure is opaque: wrong key, tampered data, and
// truncation all return ErrDecrypt.
func Decrypt(blob []byte, key [keySize]byte) ([]byte, error) {
	return decryptWithAAD(blob, key, nil)
}

// Decrypts blob using key and expects aad to match the associated data used
// during encryption. Returns ErrDecrypt when decryption or authentication fails.
func decryptWithAAD(blob []byte, key [keySize]byte, aad []byte) ([]byte, error) {
	block, err := aes.NewCipher(key[:])
	if err != nil {
		return nil, ErrDecrypt
	}

	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return nil, ErrDecrypt
	}

	if len(blob) < nonceSize+gcm.Overhead() {
		return nil, ErrDecrypt
	}

	nonce := blob[:nonceSize]
	ciphertext := blob[nonceSize:]

	plaintext, err := gcm.Open(nil, nonce, ciphertext, aad)
	if err != nil {
		return nil, ErrDecrypt
	}
	return plaintext, nil
}
