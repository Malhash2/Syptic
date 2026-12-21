package cli

import (
	"errors"
	"fmt"
	"io"
	"os"
	"sort"

	"github.com/Malhash2/Syptic/internal/vault"
)

type commandFunc func(*App, []string) error

type command struct {
	args     string
	summary  string
	callback commandFunc
}

// App is the Syptic command-line application. Streams are injected so the
// CLI can be tested without touching process-global stdin/stdout/stderr.
type App struct {
	In  io.Reader
	Out io.Writer
	Err io.Writer

	commands map[string]command
	prompter *prompter
}

func New(in io.Reader, out, err io.Writer) *App {
	return &App{
		In:       in,
		Out:      out,
		Err:      err,
		commands: defaultRegistry(),
		prompter: newPrompter(in, err),
	}
}

// Run executes args and returns a process exit code. Errors are printed to
// Err with the standard "syptic:" prefix.
func (a *App) Run(args []string) int {
	if err := a.run(args); err != nil {
		fmt.Fprintln(a.Err, "syptic:", err)
		return 1
	}
	return 0
}

func (a *App) run(args []string) error {
	if len(args) == 0 {
		return a.defaultAction()
	}

	name := args[0]
	if name == "-h" || name == "--help" {
		name = "help"
	}

	cmd, ok := a.commands[name]
	if !ok {
		return fmt.Errorf("unknown command %q", name)
	}
	return cmd.callback(a, args[1:])
}

func (a *App) defaultAction() error {
	path, err := vault.DefaultPath()
	if err != nil {
		return err
	}

	if _, err := os.Stat(path); errors.Is(err, os.ErrNotExist) {
		fmt.Fprintf(a.Err, "No vault found at %s. Creating a new vault.\n", path)
		return a.createVaultAt(path)
	} else if err != nil {
		return fmt.Errorf("stat vault: %w", err)
	}

	return a.unlockVaultAt(path)
}

func (a *App) runInit(args []string) error {
	if err := requireNoArgs("init", args); err != nil {
		return err
	}

	path, err := vault.DefaultPath()
	if err != nil {
		return err
	}

	if _, err := os.Stat(path); err == nil {
		return fmt.Errorf("%w: %s", vault.ErrVaultExists, path)
	} else if !errors.Is(err, os.ErrNotExist) {
		return fmt.Errorf("stat vault: %w", err)
	}

	fmt.Fprintf(a.Err, "Creating a new vault at %s.\n", path)
	return a.createVaultAt(path)
}

func (a *App) runUnlock(args []string) error {
	if err := requireNoArgs("unlock", args); err != nil {
		return err
	}

	path, err := vault.DefaultPath()
	if err != nil {
		return err
	}

	if _, err := os.Stat(path); errors.Is(err, os.ErrNotExist) {
		return fmt.Errorf("no vault at %s (run `syptic init`)", path)
	} else if err != nil {
		return fmt.Errorf("stat vault: %w", err)
	}

	return a.unlockVaultAt(path)
}

func (a *App) runHelp(args []string) error {
	if len(args) > 1 {
		return fmt.Errorf("usage: syptic help [command]")
	}
	if len(args) > 0 {
		name := args[0]
		cmd, ok := a.commands[name]
		if !ok {
			return fmt.Errorf("unknown command %q", name)
		}
		fmt.Fprintf(a.Out, "Usage: syptic %s\n\n%s\n", commandUsage(name, cmd), cmd.summary)
		return nil
	}

	fmt.Fprintln(a.Out, "Usage: syptic [command]")
	fmt.Fprintln(a.Out)
	fmt.Fprintln(a.Out, "Run without a command to create or unlock the vault.")
	fmt.Fprintln(a.Out)
	fmt.Fprintln(a.Out, "Commands:")

	// sorting the commands to appear in the same order consistently
	names := make([]string, 0, len(a.commands))
	for name := range a.commands {
		names = append(names, name)
	}
	sort.Strings(names)

	for _, name := range names {
		cmd := a.commands[name]
		fmt.Fprintf(a.Out, "  %-16s %s\n", commandUsage(name, cmd), cmd.summary)
	}
	fmt.Fprintln(a.Out)
	fmt.Fprintln(a.Out, `Use "syptic help <command>" for details.`)
	return nil
}

func commandUsage(name string, cmd command) string {
	if cmd.args == "" {
		return name
	}
	return name + " " + cmd.args
}

func requireNoArgs(name string, args []string) error {
	if len(args) > 0 {
		return fmt.Errorf("usage: syptic %s", name)
	}
	return nil
}

func (a *App) createVaultAt(path string) error {
	for {
		passphrase, err := a.prompter.readPassphrase("New passphrase: ")
		if err != nil {
			return err
		}
		confirm, err := a.prompter.readPassphrase("Confirm passphrase: ")
		if err != nil {
			return err
		}
		if passphrase != confirm {
			fmt.Fprintln(a.Err, "Passphrases do not match. Try again.")
			continue
		}

		if err := vault.Init(passphrase, path); err != nil {
			if errors.Is(err, vault.ErrWeakPassphrase) {
				fmt.Fprintln(a.Err, err)
				continue
			}
			return err
		}
		fmt.Fprintf(a.Err, "Vault created at %s\n", path)
		return nil
	}
}

func (a *App) unlockVaultAt(path string) error {
	passphrase, err := a.prompter.readPassphrase("Passphrase: ")
	if err != nil {
		return err
	}

	v, err := vault.Open(passphrase, path)
	if err != nil {
		return err
	}
	secrets, err := v.Secrets()
	if err != nil {
		return err
	}
	fmt.Fprintf(a.Out, "Vault unlocked at %s (%d secrets)\n", path, len(secrets))
	return nil
}
