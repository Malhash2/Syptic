package vault

import (
	"fmt"
	"time"
)

// Checks that s has required key, value, profile, project, and environment
// fields plus a known source. An empty Source is allowed.
func validateSecret(s Secret) error {
	switch {
	case s.Key == "":
		return fmt.Errorf("%w: key is required", ErrInvalidSecret)
	case s.Value == "":
		return fmt.Errorf("%w: value is required", ErrInvalidSecret)
	case s.Profile == "":
		return fmt.Errorf("%w: profile is required", ErrInvalidSecret)
	case s.Project == "":
		return fmt.Errorf("%w: project is required", ErrInvalidSecret)
	case s.Environment == "":
		return fmt.Errorf("%w: environment is required", ErrInvalidSecret)
	}

	if s.Source == "" || s.Source == SourceManual || s.Source == SourceDetected {
		return nil
	} else {
		return fmt.Errorf("%w: unknown source %q", ErrInvalidSecret, s.Source)
	}
}

// Scans secrets for the identity made from key, profile, project, and
// environment. Returns the matching index or -1.
func findSecretIndex(secrets []Secret, key, profile, project, environment string) int {
	for i, s := range secrets {
		if s.Key == key && s.Profile == profile && s.Project == project && s.Environment == environment {
			return i
		}
	}
	return -1
}

// Inserts s or updates the secret with the same identity, preserving CreatedAt
// on update. Sets timestamps to UTC, defaults an empty Source to SourceManual,
// and reports whether a new secret was created.
func (v *Vault) AddSecret(s Secret) (Secret, bool, error) {
	if err := validateSecret(s); err != nil {
		return Secret{}, false, err
	}

	secrets, err := v.Secrets()
	if err != nil {
		return Secret{}, false, err
	}

	now := time.Now().UTC()
	if s.Source == "" {
		s.Source = SourceManual
	}

	index := findSecretIndex(secrets, s.Key, s.Profile, s.Project, s.Environment)
	if index >= 0 {
		s.CreatedAt = secrets[index].CreatedAt
		s.UpdatedAt = now
		secrets[index] = s
		if err := v.Save(secrets); err != nil {
			return Secret{}, false, err
		}
		return s, false, nil
	}

	s.CreatedAt = now
	s.UpdatedAt = now
	secrets = append(secrets, s)
	if err := v.Save(secrets); err != nil {
		return Secret{}, false, err
	}
	return s, true, nil
}

// Removes the secret matching key, profile, project, and environment. Returns
// ErrSecretNotFound when no match exists.
func (v *Vault) DeleteSecret(key, profile, project, environment string) error {
	secrets, err := v.Secrets()
	if err != nil {
		return err
	}

	index := findSecretIndex(secrets, key, profile, project, environment)
	if index < 0 {
		return fmt.Errorf("%w: %s", ErrSecretNotFound, key)
	}

	secrets = append(secrets[:index], secrets[index+1:]...)
	return v.Save(secrets)
}

// Returns the secret matching key, profile, project, and environment, or
// ErrSecretNotFound when no match exists.
func (v *Vault) FindSecret(key, profile, project, environment string) (Secret, error) {
	secrets, err := v.Secrets()
	if err != nil {
		return Secret{}, err
	}

	index := findSecretIndex(secrets, key, profile, project, environment)
	if index < 0 {
		return Secret{}, fmt.Errorf("%w: %s", ErrSecretNotFound, key)
	}
	return secrets[index], nil
}
