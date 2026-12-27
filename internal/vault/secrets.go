package vault

import (
	"fmt"
	"time"
)

// validateSecret checks that a secret has every required identity field and a
// known source. An empty Source is allowed.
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

// findSecretIndex returns the index of the secret matching the identity, or -1
// when no secret matches.
func findSecretIndex(secrets []Secret, key, profile, project, environment string) int {
	for i, s := range secrets {
		if s.Key == key && s.Profile == profile && s.Project == project && s.Environment == environment {
			return i
		}
	}
	return -1
}

// AddSecret inserts a new secret or updates the existing secret with the same
// identity (key + profile + project + environment). Updates preserve CreatedAt.
// The boolean result reports whether a new secret was created. Timestamps are
// stored in UTC.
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

// DeleteSecret removes the secret matching the identity. A missing secret
// returns ErrSecretNotFound.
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

// FindSecret returns the secret matching the identity, or ErrSecretNotFound.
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
