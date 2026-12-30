package vault

import "errors"

var (
	// ErrDecrypt is returned when decryption fails for any reason.
	// Wrong key and corrupt data are intentionally indistinguishable.
	ErrDecrypt = errors.New("vault: decrypt failed")

	// ErrCorrupt is returned when decrypted data or vault metadata cannot be parsed.
	ErrCorrupt = errors.New("vault: corrupt vault data")

	// ErrVaultExists is returned when Init is asked to overwrite an existing vault.
	ErrVaultExists = errors.New("vault: vault already exists")

	// ErrWeakPassphrase is returned when a passphrase fails policy checks.
	ErrWeakPassphrase = errors.New("vault: weak passphrase")

	// ErrSecretNotFound is returned when a secret identity cannot be found.
	ErrSecretNotFound = errors.New("vault: secret not found")

	// ErrInvalidSecret is returned when a secret is missing required fields.
	ErrInvalidSecret = errors.New("vault: invalid secret")
)
