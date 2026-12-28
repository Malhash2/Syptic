package cli

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/Malhash2/Syptic/internal/vault"
)

func initTestVault(t *testing.T) string {
	t.Helper()
	path := setTempVault(t)
	if err := vault.Init(testPassphrase, path); err != nil {
		t.Fatalf("vault.Init: %v", err)
	}
	return path
}

func TestAddListGetRemoveRoundTrip(t *testing.T) {
	initTestVault(t)
	target := []string{"--project", "demo", "--profile", "work", "--environment", ".env.dev"}

	// Add with prompted value.
	addApp, out, errOut := testApp(testPassphrase + "\nvalue-from-prompt\n")
	args := append([]string{"add", "DB_URL"}, target...)
	if code := addApp.Run(args); code != 0 {
		t.Fatalf("add exit code = %d (stderr: %s)", code, errOut.String())
	}
	wantAdd := "Added DB_URL (profile=work, project=demo, environment=.env.dev)\n"
	if out.String() != wantAdd {
		t.Errorf("add stdout = %q, want %q", out.String(), wantAdd)
	}

	// Add second secret with positional value.
	add2, _, err2 := testApp(testPassphrase + "\n")
	args = append([]string{"add", "API_KEY", "second-value"}, target...)
	if code := add2.Run(args); code != 0 {
		t.Fatalf("add with value exit code = %d (stderr: %s)", code, err2.String())
	}

	// List filtered to project.
	listApp, listOut, listErr := testApp(testPassphrase + "\n")
	if code := listApp.Run([]string{"list", "--project", "demo"}); code != 0 {
		t.Fatalf("list exit code = %d (stderr: %s)", code, listErr.String())
	}
	for _, want := range []string{
		"KEY", "PROFILE", "PROJECT", "ENVIRONMENT",
		"API_KEY", "DB_URL", "work", "demo", ".env.dev",
	} {
		if !strings.Contains(listOut.String(), want) {
			t.Errorf("list output missing %q:\n%s", want, listOut.String())
		}
	}
	if strings.Contains(listOut.String(), "value-from-prompt") || strings.Contains(listOut.String(), "second-value") {
		t.Errorf("list leaked secret values:\n%s", listOut.String())
	}

	// Get value.
	getApp, getOut, getErr := testApp(testPassphrase + "\n")
	args = append([]string{"get", "DB_URL"}, target...)
	if code := getApp.Run(args); code != 0 {
		t.Fatalf("get exit code = %d (stderr: %s)", code, getErr.String())
	}
	if got, want := getOut.String(), "value-from-prompt\n"; got != want {
		t.Errorf("get stdout = %q, want %q", got, want)
	}

	// Update existing secret.
	updateApp, updateOut, updateErr := testApp(testPassphrase + "\nupdated-value\n")
	args = append([]string{"add", "DB_URL"}, target...)
	if code := updateApp.Run(args); code != 0 {
		t.Fatalf("update exit code = %d (stderr: %s)", code, updateErr.String())
	}
	if want := "Updated DB_URL (profile=work, project=demo, environment=.env.dev)\n"; updateOut.String() != want {
		t.Errorf("update stdout = %q, want %q", updateOut.String(), want)
	}

	// Remove.
	removeApp, removeOut, removeErr := testApp(testPassphrase + "\n")
	args = append([]string{"remove", "DB_URL"}, target...)
	if code := removeApp.Run(args); code != 0 {
		t.Fatalf("remove exit code = %d (stderr: %s)", code, removeErr.String())
	}
	if want := "Removed DB_URL (profile=work, project=demo, environment=.env.dev)\n"; removeOut.String() != want {
		t.Errorf("remove stdout = %q, want %q", removeOut.String(), want)
	}

	// Get removed secret fails.
	getMissing, getMissingOut, getMissingErr := testApp(testPassphrase + "\n")
	args = append([]string{"get", "DB_URL"}, target...)
	if code := getMissing.Run(args); code != 1 {
		t.Fatalf("get missing exit code = %d, want 1", code)
	}
	if getMissingOut.Len() != 0 {
		t.Errorf("get missing wrote to stdout: %q", getMissingOut.String())
	}
	if !strings.Contains(getMissingErr.String(), vault.ErrSecretNotFound.Error()) {
		t.Errorf("get missing stderr = %q, want not found", getMissingErr.String())
	}
}

func TestSecretCommandsMissingVault(t *testing.T) {
	setTempVault(t)

	for _, args := range [][]string{
		{"add", "KEY", "value"},
		{"list"},
		{"get", "KEY"},
		{"remove", "KEY"},
		{"passwd"},
	} {
		app, out, errOut := testApp("")
		if code := app.Run(args); code != 1 {
			t.Errorf("Run(%v) exit code = %d, want 1", args, code)
		}
		if out.Len() != 0 {
			t.Errorf("Run(%v) wrote to stdout: %q", args, out.String())
		}
		if !strings.Contains(errOut.String(), "no vault at") {
			t.Errorf("Run(%v) stderr = %q, want missing-vault hint", args, errOut.String())
		}
	}
}

func TestSecretCommandUsageErrors(t *testing.T) {
	initTestVault(t)

	for _, args := range [][]string{
		{"add"},
		{"add", "KEY", "value", "extra"},
		{"add", "--bogus", "KEY"},
		{"list", "extra"},
		{"get"},
		{"get", "KEY", "extra"},
		{"remove"},
		{"remove", "KEY", "extra"},
		{"passwd", "extra"},
	} {
		app, out, errOut := testApp("")
		if code := app.Run(args); code != 1 {
			t.Errorf("Run(%v) exit code = %d, want 1", args, code)
		}
		if out.Len() != 0 {
			t.Errorf("Run(%v) wrote to stdout: %q", args, out.String())
		}
		if !strings.Contains(errOut.String(), "usage: syptic "+args[0]) {
			t.Errorf("Run(%v) stderr = %q, want usage error", args, errOut.String())
		}
	}
}

func TestAddRejectsEmptyValue(t *testing.T) {
	initTestVault(t)

	app, out, errOut := testApp(testPassphrase + "\n\n")
	if code := app.Run([]string{"add", "KEY", "--project", "demo"}); code != 1 {
		t.Fatalf("add empty value exit code = %d, want 1", code)
	}
	if out.Len() != 0 {
		t.Errorf("add wrote to stdout: %q", out.String())
	}
	if !strings.Contains(errOut.String(), vault.ErrInvalidSecret.Error()) {
		t.Errorf("stderr = %q, want %q", errOut.String(), vault.ErrInvalidSecret.Error())
	}
}

func TestPasswdChangesPassphrase(t *testing.T) {
	path := initTestVault(t)
	const newPassphrase = "a brand new passphrase 42"

	app, out, errOut := testApp(testPassphrase + "\nshort\nshort\n" + newPassphrase + "\n" + newPassphrase + "\n")
	if code := app.Run([]string{"passwd"}); code != 0 {
		t.Fatalf("passwd exit code = %d (stderr: %s)", code, errOut.String())
	}
	if want := "Passphrase changed.\n"; out.String() != want {
		t.Errorf("passwd stdout = %q, want %q", out.String(), want)
	}
	if !strings.Contains(errOut.String(), vault.ErrWeakPassphrase.Error()) {
		t.Errorf("passwd stderr = %q, want weak-passphrase warning", errOut.String())
	}

	if _, err := vault.Open(testPassphrase, path); err == nil {
		t.Fatal("Open with old passphrase succeeded, want error")
	}
	if _, err := vault.Open(newPassphrase, path); err != nil {
		t.Fatalf("Open with new passphrase: %v", err)
	}
}

func TestListFilters(t *testing.T) {
	initTestVault(t)

	add := func(args ...string) {
		t.Helper()
		app, _, errOut := testApp(testPassphrase + "\n")
		if code := app.Run(append([]string{"add"}, args...)); code != 0 {
			t.Fatalf("add %v exit code = %d (stderr: %s)", args, code, errOut.String())
		}
	}
	add("KEY_A", "one", "--profile", "default", "--project", "alpha", "--environment", ".env")
	add("KEY_B", "two", "--profile", "work", "--project", "alpha", "--environment", ".env")
	add("KEY_C", "three", "--profile", "default", "--project", "beta", "--environment", ".env.dev")

	app, out, errOut := testApp(testPassphrase + "\n")
	if code := app.Run([]string{"list", "--profile", "default", "--environment", ".env"}); code != 0 {
		t.Fatalf("list exit code = %d (stderr: %s)", code, errOut.String())
	}
	if !strings.Contains(out.String(), "KEY_A") {
		t.Errorf("list missing KEY_A:\n%s", out.String())
	}
	for _, unwanted := range []string{"KEY_B", "KEY_C"} {
		if strings.Contains(out.String(), unwanted) {
			t.Errorf("list contains %s, want filtered out:\n%s", unwanted, out.String())
		}
	}
}

func TestHelpListsNewCommands(t *testing.T) {
	app, out, errOut := testApp("")
	if code := app.Run([]string{"help"}); code != 0 {
		t.Fatalf("help exit code = %d (stderr: %s)", code, errOut.String())
	}
	for _, want := range []string{"add", "list", "get", "remove", "passwd"} {
		if !strings.Contains(out.String(), want) {
			t.Errorf("help output missing %q:\n%s", want, out.String())
		}
	}
}

func TestGetNotFound(t *testing.T) {
	initTestVault(t)
	app, out, errOut := testApp(testPassphrase + "\n")
	if code := app.Run([]string{"get", "NOPE", "--project", "demo"}); code != 1 {
		t.Fatalf("get missing exit code = %d, want 1", code)
	}
	if out.Len() != 0 {
		t.Errorf("get missing wrote to stdout: %q", out.String())
	}
	if !strings.Contains(errOut.String(), vault.ErrSecretNotFound.Error()) {
		t.Errorf("stderr = %q, want %q", errOut.String(), vault.ErrSecretNotFound.Error())
	}
}

func TestDefaultProjectUsesCwdBase(t *testing.T) {
	dir := t.TempDir()
	want := filepath.Base(dir)

	orig, err := os.Getwd()
	if err != nil {
		t.Fatalf("getwd: %v", err)
	}
	if err := os.Chdir(dir); err != nil {
		t.Fatalf("chdir: %v", err)
	}
	t.Cleanup(func() {
		if err := os.Chdir(orig); err != nil {
			t.Errorf("restore cwd: %v", err)
		}
	})

	if got := defaultProject(); got != want {
		t.Fatalf("defaultProject() = %q, want %q", got, want)
	}
}
