package vault

import "errors"

var (
	// ErrDecrypt is returned when decryption fails for any reason.
	// Wrong key and corrupt data are intentionally indistinguishable.
	ErrDecrypt = errors.New("vault: decrypt failed")

	// ErrCorrupt is returned when decrypted data cannot be parsed.
	ErrCorrupt = errors.New("vault: corrupt vault data")
)
