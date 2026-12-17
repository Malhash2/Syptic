package vault

import (
	"bytes"
	"errors"
	"os"
	"path/filepath"
	"reflect"
	"runtime"
	"testing"
	"time"
)

func sampleSecrets() []Secret {
	created := time.Date(2025, 1, 2, 3, 4, 5, 123456789, time.UTC)
	updated := time.Date(2025, 6, 7, 8, 9, 10, 0, time.UTC)
	return []Secret{
		{
			Key:         "DATABASE_URL",
			Value:       "postgres://user:pass@localhost/db",
			Profile:     "personal",
			Project:     "syptic",
			Environment: "development",
			CreatedAt:   created,
			UpdatedAt:   updated,
			Source:      SourceManual,
		},
		{
			Key:         "API_KEY",
			Value:       "super-secret-value",
			Profile:     "work",
			Project:     "other-project",
			Environment: "production",
			CreatedAt:   created,
			UpdatedAt:   updated,
			Source:      SourceDetected,
		},
	}
}

func TestSaveLoadRoundTrip(t *testing.T) {
	key := testKey(0xaa)
	path := filepath.Join(t.TempDir(), "vault")
	want := sampleSecrets()

	if err := Save(want, key, path); err != nil {
		t.Fatalf("Save: %v", err)
	}

	blob, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("ReadFile: %v", err)
	}
	for _, leak := range []string{"DATABASE_URL", "super-secret-value", "postgres://"} {
		if bytes.Contains(blob, []byte(leak)) {
			t.Errorf("vault file contains plaintext %q", leak)
		}
	}

	got, err := Load(key, path)
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("Load mismatch:\n got %+v\nwant %+v", got, want)
	}

	leftovers, err := filepath.Glob(filepath.Join(filepath.Dir(path), ".syptic-*"))
	if err != nil {
		t.Fatalf("Glob: %v", err)
	}
	if len(leftovers) != 0 {
		t.Fatalf("Save left temp files behind: %v", leftovers)
	}
}

func TestSaveLoadEmptyVault(t *testing.T) {
	key := testKey(0xbb)

	cases := []struct {
		name    string
		secrets []Secret
	}{
		{name: "nil", secrets: nil},
		{name: "empty", secrets: []Secret{}},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			path := filepath.Join(t.TempDir(), "vault")
			if err := Save(tc.secrets, key, path); err != nil {
				t.Fatalf("Save: %v", err)
			}

			got, err := Load(key, path)
			if err != nil {
				t.Fatalf("Load: %v", err)
			}
			if got == nil {
				t.Fatal("Load returned nil slice, want empty non-nil slice")
			}
			if len(got) != 0 {
				t.Fatalf("Load returned %d secrets, want 0", len(got))
			}
		})
	}
}

func TestSaveOverwritesExistingVault(t *testing.T) {
	key := testKey(0xcc)
	path := filepath.Join(t.TempDir(), "vault")

	if err := Save(sampleSecrets(), key, path); err != nil {
		t.Fatalf("Save initial: %v", err)
	}
	want := sampleSecrets()[:1]
	if err := Save(want, key, path); err != nil {
		t.Fatalf("Save replacement: %v", err)
	}

	got, err := Load(key, path)
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("Load mismatch:\n got %+v\nwant %+v", got, want)
	}
}

func TestSaveFilePermissions(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("file mode permissions are not meaningful on windows")
	}

	key := testKey(0xdd)
	path := filepath.Join(t.TempDir(), "vault")
	if err := Save(nil, key, path); err != nil {
		t.Fatalf("Save: %v", err)
	}

	info, err := os.Stat(path)
	if err != nil {
		t.Fatalf("Stat: %v", err)
	}
	if got, want := info.Mode().Perm(), os.FileMode(0o600); got != want {
		t.Fatalf("vault mode = %o, want %o", got, want)
	}
}

func TestSaveMissingDirectory(t *testing.T) {
	key := testKey(0xee)
	path := filepath.Join(t.TempDir(), "missing", "vault")
	if err := Save(nil, key, path); err == nil {
		t.Fatal("Save succeeded into nonexistent directory, want error")
	}
}

func TestSaveCleansTempFileOnRenameFailure(t *testing.T) {
	key := testKey(0xef)
	dir := t.TempDir()
	path := filepath.Join(dir, "vault")
	if err := os.Mkdir(path, 0o700); err != nil {
		t.Fatalf("Mkdir: %v", err)
	}

	if err := Save(nil, key, path); err == nil {
		t.Fatal("Save over a directory succeeded, want error")
	}

	leftovers, err := filepath.Glob(filepath.Join(dir, ".syptic-*"))
	if err != nil {
		t.Fatalf("Glob: %v", err)
	}
	if len(leftovers) != 0 {
		t.Fatalf("Save left temp files behind after failure: %v", leftovers)
	}
}

func TestLoadMissingFile(t *testing.T) {
	path := filepath.Join(t.TempDir(), "nope")
	_, err := Load(testKey(0x10), path)
	if !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("Load missing file = %v, want os.ErrNotExist", err)
	}
}

func TestLoadWrongKey(t *testing.T) {
	path := filepath.Join(t.TempDir(), "vault")
	if err := Save(sampleSecrets(), testKey(0x11), path); err != nil {
		t.Fatalf("Save: %v", err)
	}

	_, err := Load(testKey(0x12), path)
	if !errors.Is(err, ErrDecrypt) {
		t.Fatalf("Load with wrong key = %v, want ErrDecrypt", err)
	}
}

func TestLoadShortOrTamperedFile(t *testing.T) {
	key := testKey(0x13)

	t.Run("empty file", func(t *testing.T) {
		path := filepath.Join(t.TempDir(), "vault")
		if err := os.WriteFile(path, nil, 0o600); err != nil {
			t.Fatalf("WriteFile: %v", err)
		}
		_, err := Load(key, path)
		if !errors.Is(err, ErrDecrypt) {
			t.Fatalf("Load empty file = %v, want ErrDecrypt", err)
		}
	})

	t.Run("tampered file", func(t *testing.T) {
		path := filepath.Join(t.TempDir(), "vault")
		if err := Save(sampleSecrets(), key, path); err != nil {
			t.Fatalf("Save: %v", err)
		}
		blob, err := os.ReadFile(path)
		if err != nil {
			t.Fatalf("ReadFile: %v", err)
		}
		blob[len(blob)-1] ^= 0xff
		if err := os.WriteFile(path, blob, 0o600); err != nil {
			t.Fatalf("WriteFile: %v", err)
		}
		_, err = Load(key, path)
		if !errors.Is(err, ErrDecrypt) {
			t.Fatalf("Load tampered file = %v, want ErrDecrypt", err)
		}
	})
}

func TestLoadCorruptJSON(t *testing.T) {
	key := testKey(0x14)

	cases := []struct {
		name      string
		plaintext []byte
	}{
		{name: "invalid json", plaintext: []byte("{not json")},
		{name: "wrong shape", plaintext: []byte(`{"key":"value"}`)},
		{name: "trailing garbage", plaintext: []byte(`[] trailing`)},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			path := filepath.Join(t.TempDir(), "vault")
			blob, err := Encrypt(tc.plaintext, key)
			if err != nil {
				t.Fatalf("Encrypt: %v", err)
			}
			if err := os.WriteFile(path, blob, 0o600); err != nil {
				t.Fatalf("WriteFile: %v", err)
			}

			_, err = Load(key, path)
			if !errors.Is(err, ErrCorrupt) {
				t.Fatalf("Load corrupt JSON = %v, want ErrCorrupt", err)
			}
		})
	}
}
