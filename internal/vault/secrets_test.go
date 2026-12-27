package vault

import (
	"errors"
	"path/filepath"
	"testing"
	"time"
)

func openTestVault(t *testing.T) *Vault {
	t.Helper()
	path := filepath.Join(t.TempDir(), "syptic", "vault")
	if err := Init(testPassphrase, path); err != nil {
		t.Fatalf("Init: %v", err)
	}
	v, err := Open(testPassphrase, path)
	if err != nil {
		t.Fatalf("Open: %v", err)
	}
	return v
}

func TestAddSecretCreateAndUpdate(t *testing.T) {
	v := openTestVault(t)

	input := Secret{
		Key:         "API_KEY",
		Value:       "first",
		Profile:     "default",
		Project:     "app",
		Environment: ".env",
	}
	created, isNew, err := v.AddSecret(input)
	if err != nil {
		t.Fatalf("AddSecret create: %v", err)
	}
	if !isNew {
		t.Fatal("AddSecret create isNew = false, want true")
	}
	if created.Source != SourceManual {
		t.Errorf("Source = %q, want %q", created.Source, SourceManual)
	}
	if created.CreatedAt.IsZero() || created.UpdatedAt.IsZero() {
		t.Fatalf("timestamps not set: %+v", created)
	}

	createdAt := created.CreatedAt
	time.Sleep(time.Millisecond)
	input.Value = "second"
	updated, isNew, err := v.AddSecret(input)
	if err != nil {
		t.Fatalf("AddSecret update: %v", err)
	}
	if isNew {
		t.Fatal("AddSecret update isNew = true, want false")
	}
	if !updated.CreatedAt.Equal(createdAt) {
		t.Errorf("CreatedAt changed: got %v, want %v", updated.CreatedAt, createdAt)
	}
	if !updated.UpdatedAt.After(createdAt) {
		t.Errorf("UpdatedAt = %v, want after %v", updated.UpdatedAt, createdAt)
	}

	got, err := v.FindSecret("API_KEY", "default", "app", ".env")
	if err != nil {
		t.Fatalf("FindSecret: %v", err)
	}
	if got.Value != "second" {
		t.Errorf("Value = %q, want %q", got.Value, "second")
	}

	secrets, err := v.Secrets()
	if err != nil {
		t.Fatalf("Secrets: %v", err)
	}
	if len(secrets) != 1 {
		t.Fatalf("len(Secrets) = %d, want 1", len(secrets))
	}
}

func TestSecretsAreScopedByIdentity(t *testing.T) {
	v := openTestVault(t)

	identities := []Secret{
		{Key: "DATABASE_URL", Value: "one", Profile: "default", Project: "app", Environment: ".env"},
		{Key: "DATABASE_URL", Value: "two", Profile: "work", Project: "app", Environment: ".env"},
		{Key: "DATABASE_URL", Value: "three", Profile: "default", Project: "app", Environment: ".env.production"},
		{Key: "DATABASE_URL", Value: "four", Profile: "default", Project: "other", Environment: ".env"},
	}
	for _, s := range identities {
		if _, _, err := v.AddSecret(s); err != nil {
			t.Fatalf("AddSecret(%+v): %v", s, err)
		}
	}

	for _, want := range identities {
		got, err := v.FindSecret(want.Key, want.Profile, want.Project, want.Environment)
		if err != nil {
			t.Fatalf("FindSecret(%+v): %v", want, err)
		}
		if got.Value != want.Value {
			t.Errorf("Value = %q, want %q", got.Value, want.Value)
		}
	}
}

func TestAddSecretRejectsInvalid(t *testing.T) {
	v := openTestVault(t)

	valid := Secret{Key: "K", Value: "V", Profile: "default", Project: "app", Environment: ".env"}
	cases := []struct {
		name string
		edit func(*Secret)
	}{
		{"missing key", func(s *Secret) { s.Key = "" }},
		{"missing value", func(s *Secret) { s.Value = "" }},
		{"missing profile", func(s *Secret) { s.Profile = "" }},
		{"missing project", func(s *Secret) { s.Project = "" }},
		{"missing environment", func(s *Secret) { s.Environment = "" }},
		{"bad source", func(s *Secret) { s.Source = "bogus" }},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			s := valid
			tc.edit(&s)
			if _, _, err := v.AddSecret(s); !errors.Is(err, ErrInvalidSecret) {
				t.Fatalf("err = %v, want %v", err, ErrInvalidSecret)
			}
		})
	}
}

func TestDeleteSecret(t *testing.T) {
	v := openTestVault(t)
	s := Secret{Key: "TOKEN", Value: "secret", Profile: "default", Project: "app", Environment: ".env"}
	if _, _, err := v.AddSecret(s); err != nil {
		t.Fatalf("AddSecret: %v", err)
	}

	if err := v.DeleteSecret("TOKEN", "default", "app", ".env"); err != nil {
		t.Fatalf("DeleteSecret: %v", err)
	}
	if _, err := v.FindSecret("TOKEN", "default", "app", ".env"); !errors.Is(err, ErrSecretNotFound) {
		t.Fatalf("FindSecret after delete err = %v, want %v", err, ErrSecretNotFound)
	}
	if err := v.DeleteSecret("TOKEN", "default", "app", ".env"); !errors.Is(err, ErrSecretNotFound) {
		t.Fatalf("second DeleteSecret err = %v, want %v", err, ErrSecretNotFound)
	}
}

func TestFindSecretNotFound(t *testing.T) {
	v := openTestVault(t)
	if _, err := v.FindSecret("NOPE", "default", "app", ".env"); !errors.Is(err, ErrSecretNotFound) {
		t.Fatalf("err = %v, want %v", err, ErrSecretNotFound)
	}
}
