// Package credentialcli connects terminal interaction to the storage interface.
package credentialcli

import (
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strconv"
	"strings"

	"github.com/deif/iectl/credentials"
	"github.com/deif/iectl/internal/localstate"
	"github.com/spf13/cobra"
	"golang.org/x/term"
)

func AddFlags(cmd *cobra.Command) {
	cmd.PersistentFlags().String("credential-identity", "", "Ed25519 private/public key file or agent SHA256 fingerprint protecting the age vault")
	cmd.PersistentFlags().String("credential-dir", "", "override iectl local trust/vault directory")
}

func Dir(cmd *cobra.Command) (string, error) {
	d, _ := cmd.Flags().GetString("credential-dir")
	if d != "" {
		return d, nil
	}

	return localstate.Dir()
}

func Interactive(cmd *cobra.Command) bool {
	b, _ := cmd.Flags().GetBool("interactive")
	return b
}

func Confirm(cmd *cobra.Command, question string, defaultYes bool) (bool, error) {
	if !Interactive(cmd) {
		return false, errors.New("confirmation required; rerun interactively")
	}

	suffix := " [y/N] "
	if defaultYes {
		suffix = " [Y/n] "
	}

	fmt.Fprint(cmd.ErrOrStderr(), question+suffix)
	line, err := readLine(cmd.InOrStdin())
	if err != nil {
		return false, err
	}

	line = strings.ToLower(strings.TrimSpace(line))
	if line == "" {
		return defaultYes, nil
	}

	return line == "yes" || line == "y", nil
}

// Do not buffer past a prompt: later password prompts read from the same fd.
func readLine(r io.Reader) (string, error) {
	var b strings.Builder
	one := make([]byte, 1)
	for b.Len() < 4096 {
		n, err := r.Read(one)
		if n > 0 {
			if one[0] == '\n' {
				return b.String(), nil
			}

			b.WriteByte(one[0])
		}

		if err != nil {
			return "", err
		}
	}

	return "", errors.New("input too long")
}

func Password(cmd *cobra.Command, prompt string) ([]byte, error) {
	if !Interactive(cmd) {
		return nil, errors.New("password prompt requires interactive mode")
	}

	f, ok := cmd.InOrStdin().(*os.File)
	if !ok || !term.IsTerminal(int(f.Fd())) {
		return nil, errors.New("password input requires a terminal")
	}

	fmt.Fprint(cmd.ErrOrStderr(), prompt)
	b, err := term.ReadPassword(int(f.Fd()))
	fmt.Fprintln(cmd.ErrOrStderr())
	return b, err
}

func Open(ctx context.Context, cmd *cobra.Command) (*credentials.AgeStore, error) {
	d, err := Dir(cmd)
	if err != nil {
		return nil, err
	}

	key, _ := cmd.Flags().GetString("credential-identity")
	opts := credentials.KeyOptions{
		Identity: key,
		Passphrase: func(path string) ([]byte, error) {
			return Password(cmd, "Passphrase for "+path+": ")
		},
	}

	if Interactive(cmd) {
		opts.Choose = func(keys []string) (int, error) {
			fmt.Fprintln(cmd.ErrOrStderr(), "Choose SSH key to protect the age password vault:")
			for i, k := range keys {
				fmt.Fprintf(cmd.ErrOrStderr(), "  %d: %s\n", i+1, k)
			}

			fmt.Fprint(cmd.ErrOrStderr(), "Key number: ")
			line, err := readLine(cmd.InOrStdin())
			if err != nil {
				return 0, err
			}

			n, err := strconv.Atoi(strings.TrimSpace(line))
			return n - 1, err
		}
	}

	return credentials.OpenAge(ctx, filepath.Clean(d), opts)
}
