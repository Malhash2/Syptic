package cli

import (
	"bytes"
	"path/filepath"
	"strings"
	"testing"

	"github.com/Malhash2/Syptic/internal/vault"
)

const testPassphrase = "correct horse battery staple"

func testApp(input string) (*App, *bytes.Buffer, *bytes.Buffer) {
	var out, errOut bytes.Buffer
	app := New(strings.NewReader(input), &out, &errOut)
	return app, &out, &errOut
}

func setTempVault(t *testing.T) string {
	t.Helper()
	dataHome := filepath.Join(t.TempDir(), "data")
	t.Setenv("XDG_DATA_HOME", dataHome)
	return filepath.Join(dataHome, "syptic", "vault")
}

func TestHelpListsCommands(t *testing.T) {
	app, out, errOut := testApp("")

	if code := app.Run([]string{"help"}); code != 0 {
		t.Fatalf("Run(help) exit code = %d, want 0 (stderr: %s)", code, errOut.String())
	}

	for _, want := range []string{
		"Usage: syptic [command]",
		"Run without a command to create or unlock the vault.",
		"help [command]",
		"init",
		"unlock",
		`Use "syptic help <command>" for details.`,
	} {
		if !strings.Contains(out.String(), want) {
			t.Errorf("help output missing %q:\n%s", want, out.String())
		}
	}
	if errOut.Len() != 0 {
		t.Errorf("help wrote to stderr: %q", errOut.String())
	}
}

func TestHelpFlagMatchesHelpCommand(t *testing.T) {
	app, out, errOut := testApp("")

	if code := app.Run([]string{"--help"}); code != 0 {
		t.Fatalf("Run(--help) exit code = %d, want 0 (stderr: %s)", code, errOut.String())
	}
	if !strings.Contains(out.String(), "Usage: syptic [command]") {
		t.Fatalf("--help output missing usage:\n%s", out.String())
	}
}

func TestHelpForCommand(t *testing.T) {
	app, out, errOut := testApp("")

	if code := app.Run([]string{"help", "init"}); code != 0 {
		t.Fatalf("Run(help init) exit code = %d, want 0 (stderr: %s)", code, errOut.String())
	}
	want := "Usage: syptic init\n\nCreate a new vault\n"
	if out.String() != want {
		t.Fatalf("help init output = %q, want %q", out.String(), want)
	}
}

func TestUnknownCommand(t *testing.T) {
	app, out, errOut := testApp("")

	if code := app.Run([]string{"nope"}); code != 1 {
		t.Fatalf("Run(nope) exit code = %d, want 1", code)
	}
	if out.Len() != 0 {
		t.Errorf("unknown command wrote to stdout: %q", out.String())
	}
	if got, want := errOut.String(), "syptic: unknown command \"nope\"\n"; got != want {
		t.Fatalf("stderr = %q, want %q", got, want)
	}
}

func TestInitAndUnlockCommands(t *testing.T) {
	path := setTempVault(t)

	initApp, _, initErr := testApp(testPassphrase + "\n" + testPassphrase + "\n")
	if code := initApp.Run([]string{"init"}); code != 0 {
		t.Fatalf("Run(init) exit code = %d, want 0 (stderr: %s)", code, initErr.String())
	}
	for _, want := range []string{
		"Creating a new vault at " + path,
		"Vault created at " + path,
	} {
		if !strings.Contains(initErr.String(), want) {
			t.Errorf("init stderr missing %q:\n%s", want, initErr.String())
		}
	}

	unlockApp, out, errOut := testApp(testPassphrase + "\n")
	if code := unlockApp.Run([]string{"unlock"}); code != 0 {
		t.Fatalf("Run(unlock) exit code = %d, want 0 (stderr: %s)", code, errOut.String())
	}
	want := "Vault unlocked at " + path + " (0 secrets)\n"
	if out.String() != want {
		t.Fatalf("unlock stdout = %q, want %q", out.String(), want)
	}
}

func TestDefaultActionCreatesThenUnlocks(t *testing.T) {
	path := setTempVault(t)

	firstApp, _, firstErr := testApp(testPassphrase + "\n" + testPassphrase + "\n")
	if code := firstApp.Run(nil); code != 0 {
		t.Fatalf("first Run() exit code = %d, want 0 (stderr: %s)", code, firstErr.String())
	}
	want := "No vault found at " + path + ". Creating a new vault.\n"
	if !strings.Contains(firstErr.String(), want) {
		t.Errorf("first-run stderr missing %q:\n%s", want, firstErr.String())
	}

	secondApp, out, secondErr := testApp(testPassphrase + "\n")
	if code := secondApp.Run(nil); code != 0 {
		t.Fatalf("second Run() exit code = %d, want 0 (stderr: %s)", code, secondErr.String())
	}
	want = "Vault unlocked at " + path + " (0 secrets)\n"
	if out.String() != want {
		t.Fatalf("second-run stdout = %q, want %q", out.String(), want)
	}
}

func TestInitRetriesWeakAndMismatchedPassphrase(t *testing.T) {
	path := setTempVault(t)

	input := strings.Join([]string{
		"short",
		"short",
		"valid passphrase one",
		"valid passphrase two",
		testPassphrase,
		testPassphrase,
	}, "\n") + "\n"

	app, _, errOut := testApp(input)
	if code := app.Run([]string{"init"}); code != 0 {
		t.Fatalf("Run(init) exit code = %d, want 0 (stderr: %s)", code, errOut.String())
	}
	for _, want := range []string{
		vault.ErrWeakPassphrase.Error(),
		"Passphrases do not match. Try again.",
		"Vault created at " + path,
	} {
		if !strings.Contains(errOut.String(), want) {
			t.Errorf("init stderr missing %q:\n%s", want, errOut.String())
		}
	}

	if _, err := vault.Open(testPassphrase, path); err != nil {
		t.Fatalf("Open created vault: %v", err)
	}
}

func TestInitRefusesExistingVault(t *testing.T) {
	path := setTempVault(t)
	if err := vault.Init(testPassphrase, path); err != nil {
		t.Fatalf("vault.Init: %v", err)
	}

	app, out, errOut := testApp("")
	if code := app.Run([]string{"init"}); code != 1 {
		t.Fatalf("Run(init) exit code = %d, want 1", code)
	}
	if out.Len() != 0 {
		t.Errorf("init wrote to stdout: %q", out.String())
	}
	for _, want := range []string{vault.ErrVaultExists.Error(), path} {
		if !strings.Contains(errOut.String(), want) {
			t.Errorf("init stderr missing %q:\n%s", want, errOut.String())
		}
	}
	if strings.Contains(errOut.String(), "New passphrase:") {
		t.Errorf("init prompted for passphrase despite existing vault:\n%s", errOut.String())
	}
}

func TestUnlockMissingVault(t *testing.T) {
	setTempVault(t)

	app, out, errOut := testApp("")
	if code := app.Run([]string{"unlock"}); code != 1 {
		t.Fatalf("Run(unlock) exit code = %d, want 1", code)
	}
	if out.Len() != 0 {
		t.Errorf("unlock wrote to stdout: %q", out.String())
	}
	if !strings.Contains(errOut.String(), "no vault at") || !strings.Contains(errOut.String(), "syptic init") {
		t.Fatalf("unlock stderr = %q, want missing-vault hint", errOut.String())
	}
}

func TestUnlockWrongPassphrase(t *testing.T) {
	path := setTempVault(t)
	if err := vault.Init(testPassphrase, path); err != nil {
		t.Fatalf("vault.Init: %v", err)
	}

	app, out, errOut := testApp("wrong passphrase\n")
	if code := app.Run([]string{"unlock"}); code != 1 {
		t.Fatalf("Run(unlock) exit code = %d, want 1", code)
	}
	if out.Len() != 0 {
		t.Errorf("unlock wrote to stdout: %q", out.String())
	}
	if !strings.Contains(errOut.String(), vault.ErrDecrypt.Error()) {
		t.Fatalf("unlock stderr = %q, want %q", errOut.String(), vault.ErrDecrypt.Error())
	}
}

func TestCommandsRejectUnexpectedArgs(t *testing.T) {
	setTempVault(t)

	for _, args := range [][]string{
		{"init", "extra"},
		{"unlock", "extra"},
		{"help", "init", "extra"},
	} {
		app, _, errOut := testApp("")
		if code := app.Run(args); code != 1 {
			t.Errorf("Run(%v) exit code = %d, want 1", args, code)
		}
		want := "usage: syptic " + args[0]
		if args[0] == "help" {
			want = "usage: syptic help [command]"
		}
		if !strings.Contains(errOut.String(), want) {
			t.Errorf("Run(%v) stderr = %q, want %q", args, errOut.String(), want)
		}
	}
}
