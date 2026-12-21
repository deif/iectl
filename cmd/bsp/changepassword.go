package bsp

import (
	"bytes"
	"errors"
	"fmt"
	"io"
	"unicode/utf8"

	"github.com/deif/iectl/auth"
	"github.com/deif/iectl/credentials"
	"github.com/deif/iectl/internal/credentialcli"
	"github.com/spf13/cobra"
)

var changePasswordCmd = &cobra.Command{
	Use:   "changepassword",
	Short: "Change an account password on one device and save it in the vault",
	Long: `Change the password of the account selected by --username on one device.
Use --password to override the saved current password, and --new-password or
--new-password-stdin for the replacement. In interactive mode, missing passwords
are prompted for without echo. This command never guesses the factory password
or generates a replacement, even if the device requires renewal.`,
	Args: cobra.NoArgs,
	RunE: runChangePassword,
}

func init() {
	changePasswordCmd.Flags().String("new-password", "", "replacement password (prefer a prompt or --new-password-stdin to keep it out of process arguments)")
	changePasswordCmd.Flags().Bool("new-password-stdin", false, "read the replacement password as a single line from stdin")
	changePasswordCmd.MarkFlagsMutuallyExclusive("new-password", "new-password-stdin")
	RootCmd.AddCommand(changePasswordCmd)
}

func runChangePassword(cmd *cobra.Command, _ []string) error {
	user, _ := cmd.Flags().GetString("username")
	if user == "" {
		return errors.New("--username must not be empty")
	}
	explicit := cmd.Flags().Changed("password")
	current, _ := cmd.Flags().GetString("password")
	if explicit && current == "" {
		return errors.New("--password must not be empty")
	}

	all, _ := cmd.Flags().GetBool("target-all")
	if all {
		return errors.New("changepassword operates on one target; do not use --target-all")
	}

	replacement, _ := cmd.Flags().GetString("new-password")
	fromStdin, _ := cmd.Flags().GetBool("new-password-stdin")
	switch {
	case cmd.Flags().Changed("new-password"):
		if replacement == "" {
			return errors.New("--new-password must not be empty")
		}
	case fromStdin:
		var err error
		replacement, err = readNewPassword(cmd.InOrStdin())
		if err != nil {
			return err
		}
	case !credentialcli.Interactive(cmd):
		return errors.New("noninteractive password change requires --new-password-stdin or --new-password")
	}

	targets, err := targetsFromFlags(cmd)
	if err != nil {
		return err
	}
	if len(targets) != 1 {
		return errors.New("changepassword requires exactly one target")
	}
	host := targets[0]
	options, err := bspConnectionOptions(cmd)
	if err != nil {
		return err
	}
	device, err := probeDevice(cmd, host, options)
	if err != nil {
		return fmt.Errorf("connect %s: %w", host, err)
	}
	defer device.Client.CloseIdleConnections()

	ctx := cmd.Context()
	store, err := credentialcli.Open(ctx, cmd)
	if err != nil {
		return fmt.Errorf("cannot save a recoverable password; device unchanged: %w", err)
	}
	defer store.Close()

	ref := credentials.Ref{Fingerprint: device.Fingerprint, Username: user}
	record, err := savedCredential(cmd, store, credentials.Record{Ref: ref}, host, user, !explicit && device.allowHostnameFallback)
	if err != nil {
		return err
	}

	var loginErr error
	currentVerified := false
	if !explicit {
		current = record.Password
		if record.Pending != "" {
			err := auth.Login(device.Client, host, user, record.Pending)
			switch {
			case err == nil:
				// An interrupted change may already have taken effect. Finalize it
				// before replacing it, or report success for a retry of that change.
				current = record.Pending
				currentVerified = true
				record.Password, record.Pending = current, ""
				addAlias(&record, host)
				if err := store.Put(ctx, record); err != nil {
					return fmt.Errorf("finalizing pending password: %w", err)
				}
				if replacement == current {
					fmt.Fprintln(cmd.ErrOrStderr(), "Requested password is already active and saved in the vault.")
					return nil
				}
			case errors.Is(err, auth.ErrPasswordRenewal):
				// The device accepted the pending password but requires renewal.
				current = record.Pending
				currentVerified = true
				loginErr = err
			case !errors.Is(err, auth.ErrInvalidCredentials):
				return fmt.Errorf("pending credential recovery: %w", err)
			}
		}
	}

	// A successful login authorizes a voluntary change. A renewal response also
	// confirms the current password, and uses the existing expired-password flow.
	if current != "" && !currentVerified {
		loginErr = auth.Login(device.Client, host, user, current)
	}
	if !explicit && (current == "" || errors.Is(loginErr, auth.ErrInvalidCredentials)) {
		if !credentialcli.Interactive(cmd) {
			return errors.New("no usable saved current password; supply --password or rerun interactively")
		}
		current, err = promptChangePassword(cmd, fmt.Sprintf("Current password for %s@%s: ", user, host))
		if err != nil {
			return err
		}
		loginErr = auth.Login(device.Client, host, user, current)
	}
	if loginErr != nil && !errors.Is(loginErr, auth.ErrPasswordRenewal) {
		return fmt.Errorf("authenticate current password: %w", loginErr)
	}

	if replacement == "" {
		replacement, err = promptChangePassword(cmd, "New password: ")
		if err != nil {
			return err
		}
		confirmation, err := credentialcli.Password(cmd, "Confirm new password: ")
		if err != nil {
			return err
		}
		match := string(confirmation) == replacement
		clear(confirmation)
		if !match {
			return errors.New("new passwords do not match; device unchanged")
		}
	}
	if replacement == current {
		return errors.New("new password must differ from the current password")
	}

	return commitPasswordChange(cmd, device.Client, host, user, current, replacement, record, store)
}

func promptChangePassword(cmd *cobra.Command, prompt string) (string, error) {
	b, err := credentialcli.Password(cmd, prompt)
	if err != nil {
		return "", err
	}
	defer clear(b)
	if len(b) == 0 {
		return "", errors.New("password must not be empty")
	}
	return string(b), nil
}

func readNewPassword(r io.Reader) (string, error) {
	const maxPasswordBytes = 4096
	b, err := io.ReadAll(io.LimitReader(r, maxPasswordBytes+3))
	defer clear(b)
	if err != nil {
		return "", fmt.Errorf("read new password from stdin: %w", err)
	}
	line, newline := bytes.CutSuffix(b, []byte("\n"))
	if newline {
		line = bytes.TrimSuffix(line, []byte("\r"))
	}
	if len(line) > maxPasswordBytes || bytes.ContainsRune(line, '\n') {
		return "", errors.New("--new-password-stdin requires a single line of at most 4096 bytes")
	}
	if len(line) == 0 {
		return "", errors.New("new password from stdin must not be empty")
	}
	// The password API sends JSON strings; do not silently replace invalid UTF-8.
	if !utf8.Valid(line) {
		return "", errors.New("new password from stdin must be valid UTF-8")
	}
	return string(line), nil
}
