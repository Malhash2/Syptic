package cli

import (
	"bufio"
	"errors"
	"fmt"
	"io"
	"os"
	"strings"

	"golang.org/x/term"
)

type prompter struct {
	in  io.Reader
	out io.Writer
	br  *bufio.Reader
}

// Creates a prompter that reads from in, writes prompts to out, and buffers
// input for non-terminal readers.
func newPrompter(in io.Reader, out io.Writer) *prompter {
	return &prompter{in: in, out: out, br: bufio.NewReader(in)}
}

// Writes prompt to the prompter output and reads one line from input. Hides
// input with term.ReadPassword when input is a terminal; otherwise reads a
// newline-terminated line.
func (p *prompter) readHidden(prompt string) (string, error) {
	fmt.Fprint(p.out, prompt)

	if f, ok := p.in.(*os.File); ok {
		fd := int(f.Fd())
		if term.IsTerminal(fd) {
			line, err := term.ReadPassword(fd)
			fmt.Fprintln(p.out)
			if err != nil {
				return "", fmt.Errorf("read passphrase: %w", err)
			}
			return string(line), nil
		}
	}

	line, err := p.br.ReadString('\n')
	fmt.Fprintln(p.out)
	if err != nil && !errors.Is(err, io.EOF) {
		return "", fmt.Errorf("read passphrase: %w", err)
	}
	if line == "" && err != nil {
		return "", fmt.Errorf("read passphrase: %w", err)
	}
	return strings.TrimRight(line, "\r\n"), nil
}
