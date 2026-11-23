package cmd

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"path/filepath"
	"sort"

	"github.com/deif/iectl/credentials"
	"github.com/deif/iectl/internal/credentialcli"
	"github.com/deif/iectl/trust"
	"github.com/spf13/cobra"
)

// Pointer fields ensure secrets are absent from ordinary JSON, including when
// empty passwords must be represented explicitly in revealed output.
func writeCredentialList(w io.Writer, records []credentials.Record, reveal, asJSON bool) error {
	type entry struct {
		Fingerprint     string   `json:"fingerprint"`
		Username        string   `json:"username"`
		Hostnames       []string `json:"hostnames"`
		Pending         bool     `json:"pending"`
		Password        *string  `json:"password,omitempty"`
		PendingPassword *string  `json:"pendingPassword,omitempty"`
	}

	out := make([]entry, 0, len(records))
	for _, r := range records {
		e := entry{
			Fingerprint: r.Fingerprint,
			Username:    r.Username,
			Hostnames:   r.Hostnames,
			Pending:     r.Pending != "",
		}

		if reveal {
			password := r.Password
			e.Password = &password
			if r.Pending != "" {
				pending := r.Pending
				e.PendingPassword = &pending
			}
		}

		out = append(out, e)
	}

	sort.Slice(out, func(i, j int) bool {
		return out[i].Fingerprint+out[i].Username < out[j].Fingerprint+out[j].Username
	})

	if asJSON {
		return json.NewEncoder(w).Encode(out)
	}

	for _, r := range out {
		if _, err := fmt.Fprintf(w, "%s  %s  %v  pending=%t", r.Fingerprint, r.Username, r.Hostnames, r.Pending); err != nil {
			return err
		}

		if reveal {
			if _, err := fmt.Fprintf(w, "  password=%q", *r.Password); err != nil {
				return err
			}

			if r.PendingPassword != nil {
				if _, err := fmt.Fprintf(w, "  pendingPassword=%q", *r.PendingPassword); err != nil {
					return err
				}
			}
		}

		if _, err := fmt.Fprintln(w); err != nil {
			return err
		}
	}

	return nil
}

func init() {
	credentialcli.AddFlags(rootCmd)
	group := &cobra.Command{
		Use:   "credentials",
		Short: "Inspect locally saved device credentials (no device login)",
	}

	list := &cobra.Command{
		Use:   "list",
		Args:  cobra.NoArgs,
		Short: "List saved credentials; --reveal explicitly discloses passwords",
		RunE:  runCredentialsList,
	}

	list.Flags().Bool("reveal", false, "print all current and pending passwords to stdout")
	get := &cobra.Command{
		Use:   "get",
		Args:  cobra.NoArgs,
		Short: "Look up a password offline; --reveal explicitly discloses it",
		RunE:  runCredentialsGet,
	}

	get.Flags().String("hostname", "", "locally recorded hostname or address")
	get.Flags().String("fingerprint", "", "TLS public-key SHA256 fingerprint")
	get.MarkFlagsOneRequired("hostname", "fingerprint")
	get.Flags().String("username", "admin", "account username")
	get.Flags().Bool("reveal", false, "print the secret password to stdout")
	get.Flags().Bool("pending", false, "select pending password from an interrupted change")
	remove := &cobra.Command{
		Use:   "forget",
		Args:  cobra.NoArgs,
		Short: "Delete a locally saved account password and pending recovery password; keep trust",
		RunE:  runCredentialsForget,
	}

	remove.Flags().String("hostname", "", "locally recorded hostname or address")
	remove.Flags().String("fingerprint", "", "TLS public-key SHA256 fingerprint")
	remove.MarkFlagsOneRequired("hostname", "fingerprint")
	remove.Flags().String("username", "admin", "account username")
	remove.Flags().Bool("all", false, "delete all identities matching the selectors and username")
	remove.Flags().Bool("yes", false, "confirm deletion without prompting, including any pending recovery password")

	group.AddCommand(list, get, remove)
	rootCmd.AddCommand(group)
	tg := &cobra.Command{
		Use:   "trust",
		Short: "Manage locally trusted device TLS keys",
	}

	forget := &cobra.Command{
		Use:   "forget",
		Args:  cobra.NoArgs,
		Short: "Remove a hostname pin without deleting passwords",
		RunE:  runTrustForget,
	}

	forget.Flags().String("hostname", "", "hostname/address whose saved TLS pin should be removed")
	forget.MarkFlagRequired("hostname")
	trustList := &cobra.Command{
		Use:   "list",
		Args:  cobra.NoArgs,
		Short: "List locally trusted hostnames and TLS fingerprints",
		RunE:  runTrustList,
	}

	tg.AddCommand(forget, trustList)
	rootCmd.AddCommand(tg)
}

func runCredentialsList(cmd *cobra.Command, args []string) error {
	s, err := credentialcli.Open(cmd.Context(), cmd)
	if err != nil {
		return err
	}

	defer s.Close()
	records, err := s.List(cmd.Context())
	if err != nil {
		return err
	}

	reveal, _ := cmd.Flags().GetBool("reveal")
	asJSON, _ := cmd.Flags().GetBool("json")
	return writeCredentialList(cmd.OutOrStdout(), records, reveal, asJSON)
}

func runCredentialsGet(cmd *cobra.Command, args []string) error {
	host, _ := cmd.Flags().GetString("hostname")
	fp, _ := cmd.Flags().GetString("fingerprint")
	user, _ := cmd.Flags().GetString("username")
	s, err := credentialcli.Open(cmd.Context(), cmd)
	if err != nil {
		return err
	}

	defer s.Close()
	records, err := s.List(cmd.Context())
	if err != nil {
		return err
	}

	r, err := selectCredential(records, host, fp, user)
	if err != nil {
		return err
	}
	reveal, _ := cmd.Flags().GetBool("reveal")
	pending, _ := cmd.Flags().GetBool("pending")
	if !reveal {
		fmt.Fprintf(cmd.OutOrStdout(), "%s  %s  %v  pending=%t\nUse --reveal to disclose the password.\n", r.Fingerprint, r.Username, r.Hostnames, r.Pending != "")
		return nil
	}

	password := r.Password
	if pending {
		password = r.Pending
	}

	if password == "" {
		return errors.New("no password in selected slot (try --pending after an interrupted password change)")
	}

	fmt.Fprintln(cmd.OutOrStdout(), password)
	return nil
}

func runTrustForget(cmd *cobra.Command, args []string) error {
	d, err := credentialcli.Dir(cmd)
	if err != nil {
		return err
	}

	h, _ := cmd.Flags().GetString("hostname")
	return (trust.Store{Path: filepath.Join(d, "known_hosts.json")}).Forget(h)
}

func runTrustList(cmd *cobra.Command, args []string) error {
	d, err := credentialcli.Dir(cmd)
	if err != nil {
		return err
	}

	entries, err := (trust.Store{Path: filepath.Join(d, "known_hosts.json")}).List()
	if err != nil {
		return err
	}

	asJSON, _ := cmd.Flags().GetBool("json")
	if asJSON {
		return json.NewEncoder(cmd.OutOrStdout()).Encode(entries)
	}

	for _, entry := range entries {
		if _, err := fmt.Fprintf(cmd.OutOrStdout(), "%s  %s\n", entry.Hostname, entry.Fingerprint); err != nil {
			return err
		}
	}

	return nil
}

func runCredentialsForget(cmd *cobra.Command, args []string) error {
	host, _ := cmd.Flags().GetString("hostname")
	fp, _ := cmd.Flags().GetString("fingerprint")
	user, _ := cmd.Flags().GetString("username")

	s, err := credentialcli.Open(cmd.Context(), cmd)
	if err != nil {
		return err
	}
	defer s.Close()

	records, err := s.List(cmd.Context())
	if err != nil {
		return err
	}

	matches := matchingCredentials(records, host, fp, user)
	if len(matches) == 0 {
		return credentials.ErrNotFound
	}

	all, _ := cmd.Flags().GetBool("all")
	yes, _ := cmd.Flags().GetBool("yes")
	ambiguous := len(matches) > 1 && !all
	if ambiguous && (yes || !credentialcli.Interactive(cmd)) {
		return errors.New("hostname matches multiple device identities; select --fingerprint or explicitly use --all")
	}

	// Ambiguous interactive selection always needs explicit confirmation of scope.
	if !yes {
		fmt.Fprintf(cmd.ErrOrStderr(), "Selected %d saved credential identities for %s:\n", len(matches), user)
		for _, record := range matches {
			fmt.Fprintf(cmd.ErrOrStderr(), "  %s  %v  pending=%t\n", record.Fingerprint, record.Hostnames, record.Pending != "")
		}

		question := fmt.Sprintf("Delete all %d selected credentials, including current and pending recovery passwords?\nDevice trust and device accounts will not change.", len(matches))
		yes, err = credentialcli.Confirm(cmd, question, false)
		if err != nil {
			return err
		}
		if !yes {
			return errors.New("credential deletion declined; no changes made")
		}
	}

	for i, record := range matches {
		if err := s.Delete(cmd.Context(), record.Ref); err != nil {
			return fmt.Errorf("deleted %d of %d credentials; deleting %s: %w", i, len(matches), record.Fingerprint, err)
		}

		fmt.Fprintf(cmd.OutOrStdout(), "Forgot saved credentials for %s (%s); device trust unchanged.\n", record.Username, record.Fingerprint)
	}

	return nil
}

func selectCredential(records []credentials.Record, host, fingerprint, username string) (credentials.Record, error) {
	matches := matchingCredentials(records, host, fingerprint, username)
	if len(matches) == 0 {
		return credentials.Record{}, credentials.ErrNotFound
	}
	if len(matches) > 1 {
		return credentials.Record{}, errors.New("hostname matches multiple device identities; select --fingerprint")
	}

	return matches[0], nil
}

func matchingCredentials(records []credentials.Record, host, fingerprint, username string) []credentials.Record {
	var matches []credentials.Record
	for _, record := range records {
		if record.Username == username && credentialMatches(record, host, fingerprint) {
			matches = append(matches, record)
		}
	}

	return matches
}

func credentialMatches(record credentials.Record, host, fingerprint string) bool {
	if fingerprint != "" && fingerprint != record.Fingerprint {
		return false
	}
	if host == "" {
		return fingerprint != ""
	}

	for _, alias := range record.Hostnames {
		if trust.Normalize(alias) == trust.Normalize(host) {
			return true
		}
	}

	return false
}
