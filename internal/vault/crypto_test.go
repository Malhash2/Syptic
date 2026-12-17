package vault

import (
	"bytes"
	"errors"
	"testing"
)

func testKey(seed byte) [keySize]byte {
	var k [keySize]byte
	for i := range k {
		k[i] = seed
	}
	return k
}

func TestEncryptDecryptRoundTrip(t *testing.T) {
	key := testKey(0x42)

	large := bytes.Repeat([]byte("syptic-secret-"), 4096)
	cases := []struct {
		name      string
		plaintext []byte
	}{
		{name: "empty", plaintext: nil},
		{name: "ascii", plaintext: []byte("hello vault")},
		{name: "binary", plaintext: []byte{0x00, 0xff, 0x10, 0x0a, 0x00}},
		{name: "large", plaintext: large},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			blob, err := Encrypt(tc.plaintext, key)
			if err != nil {
				t.Fatalf("Encrypt: %v", err)
			}
			if got, want := len(blob), nonceSize+len(tc.plaintext)+16; got != want {
				t.Fatalf("blob length = %d, want %d", got, want)
			}

			got, err := Decrypt(blob, key)
			if err != nil {
				t.Fatalf("Decrypt: %v", err)
			}
			if !bytes.Equal(got, tc.plaintext) {
				t.Fatalf("round trip mismatch: got %x, want %x", got, tc.plaintext)
			}
		})
	}
}

func TestEncryptUsesFreshNonce(t *testing.T) {
	key := testKey(0x01)
	plaintext := []byte("same plaintext every time")

	first, err := Encrypt(plaintext, key)
	if err != nil {
		t.Fatalf("Encrypt first: %v", err)
	}
	second, err := Encrypt(plaintext, key)
	if err != nil {
		t.Fatalf("Encrypt second: %v", err)
	}

	if bytes.Equal(first, second) {
		t.Fatal("two encryptions of the same plaintext produced identical blobs")
	}
	if bytes.Equal(first[:nonceSize], second[:nonceSize]) {
		t.Fatal("nonce was reused")
	}

	for i, blob := range [][]byte{first, second} {
		got, err := Decrypt(blob, key)
		if err != nil {
			t.Fatalf("Decrypt blob %d: %v", i, err)
		}
		if !bytes.Equal(got, plaintext) {
			t.Fatalf("blob %d decrypted to %q, want %q", i, got, plaintext)
		}
	}
}

func TestDecryptWrongKey(t *testing.T) {
	blob, err := Encrypt([]byte("top secret"), testKey(0x01))
	if err != nil {
		t.Fatalf("Encrypt: %v", err)
	}

	_, err = Decrypt(blob, testKey(0x02))
	if !errors.Is(err, ErrDecrypt) {
		t.Fatalf("Decrypt with wrong key = %v, want ErrDecrypt", err)
	}
}

func TestDecryptTamperedBlob(t *testing.T) {
	key := testKey(0x07)
	blob, err := Encrypt([]byte("top secret"), key)
	if err != nil {
		t.Fatalf("Encrypt: %v", err)
	}

	mutations := []struct {
		name   string
		mutate func([]byte) []byte
	}{
		{
			name: "nonce",
			mutate: func(b []byte) []byte {
				out := bytes.Clone(b)
				out[0] ^= 0xff
				return out
			},
		},
		{
			name: "ciphertext",
			mutate: func(b []byte) []byte {
				out := bytes.Clone(b)
				out[nonceSize] ^= 0xff
				return out
			},
		},
		{
			name: "auth tag",
			mutate: func(b []byte) []byte {
				out := bytes.Clone(b)
				out[len(out)-1] ^= 0xff
				return out
			},
		},
		{
			name: "truncated",
			mutate: func(b []byte) []byte {
				return b[:len(b)-1]
			},
		},
	}

	for _, tc := range mutations {
		t.Run(tc.name, func(t *testing.T) {
			_, err := Decrypt(tc.mutate(blob), key)
			if !errors.Is(err, ErrDecrypt) {
				t.Fatalf("Decrypt tampered %s = %v, want ErrDecrypt", tc.name, err)
			}
		})
	}
}

func TestDecryptTooShort(t *testing.T) {
	key := testKey(0x07)
	cases := []struct {
		name string
		blob []byte
	}{
		{name: "nil", blob: nil},
		{name: "empty", blob: []byte{}},
		{name: "nonce only", blob: make([]byte, nonceSize)},
		{name: "one byte short", blob: make([]byte, nonceSize+16-1)},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			_, err := Decrypt(tc.blob, key)
			if !errors.Is(err, ErrDecrypt) {
				t.Fatalf("Decrypt(%s) = %v, want ErrDecrypt", tc.name, err)
			}
		})
	}
}
