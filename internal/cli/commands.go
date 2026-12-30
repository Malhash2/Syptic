package cli

import (
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"sort"
	"text/tabwriter"

	"github.com/Malhash2/Syptic/internal/vault"
	"github.com/spf13/pflag"
)

// secretTarget holds the identity fields used to locate or create a secret.
type secretTarget struct {
	profile     string
	project     string
	environment string
}

// Returns the default identity fields for secret commands.
func defaultSecretTarget() secretTarget {
	return secretTarget{
		profile:     "default",
		project:     defaultProject(),
		environment: ".env",
	}
}

// Guesses the project name from the current directory base. This is temporary
// until project registration exists.
func defaultProject() string {
	wd, err := os.Getwd()
	if err != nil {
		return "default"
	}
	return filepath.Base(wd)
}

// Registers the shared identity flags on fs, writing parsed values into target.
// The current field values of target serve as the flag defaults.
func bindSecretFlags(fs *pflag.FlagSet, target *secretTarget) {
	fs.StringVar(&target.profile, "profile", target.profile, "profile name")
	fs.StringVar(&target.project, "project", target.project, "project name")
	fs.StringVar(&target.environment, "environment", target.environment, "environment file")
}

// Creates a pflag.FlagSet named name with the shared identity flags bound to
// target. Omitted flags keep target's current field values as defaults.
func newSecretFlagSet(name string, target *secretTarget) *pflag.FlagSet {
	fs := pflag.NewFlagSet(name, pflag.ContinueOnError)
	fs.SetOutput(io.Discard)
	bindSecretFlags(fs, target)
	return fs
}

// Parses fs against args using name for usage errors and returns the remaining
// positional arguments.
func parseSecretFlags(fs *pflag.FlagSet, name string, args []string) ([]string, error) {
	if err := fs.Parse(args); err != nil {
		return nil, fmt.Errorf("%v (usage: syptic %s)", err, commandUsage(name, defaultRegistry()[name]))
	}
	return fs.Args(), nil
}

// Prompts for the passphrase and opens the vault at the default path, returning
// a missing-vault hint when the file does not exist.
func (a *App) openDefaultVault() (*vault.Vault, error) {
	path, err := vault.DefaultPath()
	if err != nil {
		return nil, err
	}
	if _, err := os.Stat(path); errors.Is(err, os.ErrNotExist) {
		return nil, fmt.Errorf("no vault at %s (run `syptic init`)", path)
	} else if err != nil {
		return nil, fmt.Errorf("stat vault: %w", err)
	}
	return a.openVaultAt(path)
}

// Parses optional identity flags and a key plus optional value from args, opens
// the vault, and adds or updates the secret. Prompts for the value when omitted.
func (a *App) runAdd(args []string) error {
	target := defaultSecretTarget()
	fs := newSecretFlagSet("add", &target)
	rest, err := parseSecretFlags(fs, "add", args)
	if err != nil {
		return err
	}
	if len(rest) < 1 || len(rest) > 2 {
		return fmt.Errorf("usage: syptic %s", commandUsage("add", defaultRegistry()["add"]))
	}

	key := rest[0]
	v, err := a.openDefaultVault()
	if err != nil {
		return err
	}

	var value string
	if len(rest) == 2 {
		value = rest[1]
	} else {
		value, err = a.prompter.readHidden("Value: ")
		if err != nil {
			return err
		}
	}

	_, created, err := v.AddSecret(vault.Secret{
		Key:         key,
		Value:       value,
		Profile:     target.profile,
		Project:     target.project,
		Environment: target.environment,
		Source:      vault.SourceManual,
	})
	if err != nil {
		return err
	}

	action := "Added"
	if !created {
		action = "Updated"
	}
	fmt.Fprintf(a.Out, "%s %s (profile=%s, project=%s, environment=%s)\n",
		action, key, target.profile, target.project, target.environment)
	return nil
}

// Parses identity flags from args as optional filters, opens the vault, and
// prints matching secrets as a table without values.
func (a *App) runList(args []string) error {
	var target secretTarget
	fs := newSecretFlagSet("list", &target)
	rest, err := parseSecretFlags(fs, "list", args)
	if err != nil {
		return err
	}
	if len(rest) != 0 {
		return fmt.Errorf("usage: syptic %s", commandUsage("list", defaultRegistry()["list"]))
	}

	v, err := a.openDefaultVault()
	if err != nil {
		return err
	}
	secrets, err := v.Secrets()
	if err != nil {
		return err
	}

	matched := make([]vault.Secret, 0, len(secrets))
	for _, s := range secrets {
		if target.profile != "" && s.Profile != target.profile {
			continue
		}
		if target.project != "" && s.Project != target.project {
			continue
		}
		if target.environment != "" && s.Environment != target.environment {
			continue
		}
		matched = append(matched, s)
	}

	sort.Slice(matched, func(i, j int) bool {
		a, b := matched[i], matched[j]
		if a.Key != b.Key {
			return a.Key < b.Key
		}
		if a.Profile != b.Profile {
			return a.Profile < b.Profile
		}
		if a.Project != b.Project {
			return a.Project < b.Project
		}
		return a.Environment < b.Environment
	})

	w := tabwriter.NewWriter(a.Out, 0, 0, 2, ' ', 0)
	fmt.Fprintln(w, "KEY\tPROFILE\tPROJECT\tENVIRONMENT")
	for _, s := range matched {
		fmt.Fprintf(w, "%s\t%s\t%s\t%s\n", s.Key, s.Profile, s.Project, s.Environment)
	}
	return w.Flush()
}

// Parses identity flags and a key from args, opens the vault, and prints the
// matching secret value.
func (a *App) runGet(args []string) error {
	target := defaultSecretTarget()
	fs := newSecretFlagSet("get", &target)
	rest, err := parseSecretFlags(fs, "get", args)
	if err != nil {
		return err
	}
	if len(rest) != 1 {
		return fmt.Errorf("usage: syptic %s", commandUsage("get", defaultRegistry()["get"]))
	}

	v, err := a.openDefaultVault()
	if err != nil {
		return err
	}
	s, err := v.FindSecret(rest[0], target.profile, target.project, target.environment)
	if err != nil {
		return err
	}
	fmt.Fprintln(a.Out, s.Value)
	return nil
}

// Parses identity flags and a key from args, opens the vault, and deletes the
// matching secret.
func (a *App) runRemove(args []string) error {
	target := defaultSecretTarget()
	fs := newSecretFlagSet("remove", &target)
	rest, err := parseSecretFlags(fs, "remove", args)
	if err != nil {
		return err
	}
	if len(rest) != 1 {
		return fmt.Errorf("usage: syptic %s", commandUsage("remove", defaultRegistry()["remove"]))
	}

	v, err := a.openDefaultVault()
	if err != nil {
		return err
	}
	if err := v.DeleteSecret(rest[0], target.profile, target.project, target.environment); err != nil {
		return err
	}
	fmt.Fprintf(a.Out, "Removed %s (profile=%s, project=%s, environment=%s)\n",
		rest[0], target.profile, target.project, target.environment)
	return nil
}

// Rejects args, prompts for a new passphrase and confirmation, and re-wraps the
// vault master key. Retries weak and mismatched passphrases until valid input
// or EOF.
func (a *App) runPasswd(args []string) error {
	if err := requireNoArgs("passwd", args); err != nil {
		return err
	}
	v, err := a.openDefaultVault()
	if err != nil {
		return err
	}

	for {
		newPassphrase, err := a.prompter.readHidden("New passphrase: ")
		if err != nil {
			return err
		}
		confirm, err := a.prompter.readHidden("Confirm passphrase: ")
		if err != nil {
			return err
		}
		if newPassphrase != confirm {
			fmt.Fprintln(a.Err, "Passphrases do not match. Try again.")
			continue
		}

		err = v.ChangePassphrase(newPassphrase)
		if errors.Is(err, vault.ErrWeakPassphrase) {
			fmt.Fprintln(a.Err, err)
			continue
		}
		if err != nil {
			return err
		}
		break
	}
	fmt.Fprintln(a.Out, "Passphrase changed.")
	return nil
}
