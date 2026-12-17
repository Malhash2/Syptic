package vault

import (
	"fmt"
	"os"
	"path/filepath"
)

const (
	appDirName    = "syptic"
	vaultFileName = "vault"
)

// DefaultPath returns the default vault path, following XDG:
// $XDG_DATA_HOME/syptic/vault, defaulting to ~/.local/share/syptic/vault.
// Relative XDG_DATA_HOME values are ignored per the XDG Base Directory spec.
func DefaultPath() (string, error) {
	if dataHome := os.Getenv("XDG_DATA_HOME"); dataHome != "" && filepath.IsAbs(dataHome) {
		return filepath.Join(dataHome, appDirName, vaultFileName), nil
	}

	home, err := os.UserHomeDir()
	if err != nil {
		return "", fmt.Errorf("vault: determine home directory: %w", err)
	}
	return filepath.Join(home, ".local", "share", appDirName, vaultFileName), nil
}
