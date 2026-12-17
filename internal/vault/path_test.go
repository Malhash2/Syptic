package vault

import (
	"path/filepath"
	"testing"
)

func TestDefaultPathUsesXDGDataHome(t *testing.T) {
	dataHome := filepath.Join(t.TempDir(), "data")
	t.Setenv("XDG_DATA_HOME", dataHome)
	t.Setenv("HOME", filepath.Join(t.TempDir(), "home"))

	got, err := DefaultPath()
	if err != nil {
		t.Fatalf("DefaultPath: %v", err)
	}
	want := filepath.Join(dataHome, "syptic", "vault")
	if got != want {
		t.Fatalf("DefaultPath = %q, want %q", got, want)
	}
}

func TestDefaultPathFallsBackToLocalShare(t *testing.T) {
	home := filepath.Join(t.TempDir(), "home")
	t.Setenv("XDG_DATA_HOME", "")
	t.Setenv("HOME", home)

	got, err := DefaultPath()
	if err != nil {
		t.Fatalf("DefaultPath: %v", err)
	}
	want := filepath.Join(home, ".local", "share", "syptic", "vault")
	if got != want {
		t.Fatalf("DefaultPath = %q, want %q", got, want)
	}
}

func TestDefaultPathIgnoresRelativeXDGDataHome(t *testing.T) {
	home := filepath.Join(t.TempDir(), "home")
	t.Setenv("XDG_DATA_HOME", "relative/data")
	t.Setenv("HOME", home)

	got, err := DefaultPath()
	if err != nil {
		t.Fatalf("DefaultPath: %v", err)
	}
	want := filepath.Join(home, ".local", "share", "syptic", "vault")
	if got != want {
		t.Fatalf("DefaultPath = %q, want %q", got, want)
	}
}
