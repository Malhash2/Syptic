package main

import (
	"bufio"
	"errors"
	"fmt"
	"io"
	"os"
	"strings"

	"golang.org/x/term"

	"github.com/Malhash2/Syptic/internal/vault"
)

func main() {
	if err := run(); err != nil {
		fmt.Fprintln(os.Stderr, "syptic:", err)
		os.Exit(1)
	}
}

func run() error {
	// no flags yet
	if len(os.Args) > 1 {
		return fmt.Errorf("unknown command %q", os.Args[1])
	}

	path, err := vault.DefaultPath()
	if err != nil {
		return err
	}

	if _, err := os.Stat(path); errors.Is(err, os.ErrNotExist) {
		return createVault(path)
	} else if err != nil {
		return fmt.Errorf("stat vault: %w", err)
	}

	return unlockVault(path)
}

func createVault(path string) error {
	fmt.Fprintf(os.Stderr, "No vault found at %s. Creating a new vault.\n", path)

	prompts := newPassphrasePrompter()
	for {
		passphrase, err := prompts.read("New passphrase: ")
		if err != nil {
			return err
		}
		confirm, err := prompts.read("Confirm passphrase: ")
		if err != nil {
			return err
		}
		if passphrase != confirm {
			fmt.Fprintln(os.Stderr, "Passphrases do not match. Try again.")
			continue
		}

		if err := vault.Init(passphrase, path); err != nil {
			if errors.Is(err, vault.ErrWeakPassphrase) {
				fmt.Fprintln(os.Stderr, err)
				continue
			}
			return err
		}
		fmt.Fprintf(os.Stderr, "Vault created at %s\n", path)
		return nil
	}
}

func unlockVault(path string) error {
	prompts := newPassphrasePrompter()
	passphrase, err := prompts.read("Passphrase: ")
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
	fmt.Printf("Vault unlocked at %s (%d secrets)\n", path, len(secrets))
	return nil
}

type passphrasePrompter struct {
	stdin *bufio.Reader
}

func newPassphrasePrompter() *passphrasePrompter {
	return &passphrasePrompter{stdin: bufio.NewReader(os.Stdin)}
}

func (p *passphrasePrompter) read(prompt string) (string, error) {
	fmt.Fprint(os.Stderr, prompt)
	fd := int(os.Stdin.Fd())

	if term.IsTerminal(fd) {
		line, err := term.ReadPassword(fd)
		fmt.Fprintln(os.Stderr)
		if err != nil {
			return "", fmt.Errorf("read passphrase: %w", err)
		}
		return string(line), nil
	}

	line, err := p.stdin.ReadString('\n')
	fmt.Fprintln(os.Stderr)
	if err != nil && !errors.Is(err, io.EOF) {
		return "", fmt.Errorf("read passphrase: %w", err)
	}
	if line == "" && err != nil {
		return "", fmt.Errorf("read passphrase: %w", err)
	}
	return strings.TrimRight(line, "\r\n"), nil
}
