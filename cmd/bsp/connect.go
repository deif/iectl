package bsp

import (
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"time"

	"github.com/deif/iectl/auth"
	"github.com/deif/iectl/credentials"
	"github.com/deif/iectl/internal/credentialcli"
	"github.com/deif/iectl/target"
	"github.com/deif/iectl/trust"
	"github.com/spf13/cobra"
)

func connectTarget(cmd *cobra.Command, host, user, bootstrap string, options []auth.Option) (target.Endpoint, error) {
	endpoint := target.Endpoint{Hostname: host}
	c, err := auth.Client(options...)
	if err != nil {
		return endpoint, err
	}

	transport, ok := c.Transport.(*http.Transport)
	if !ok {
		return endpoint, errors.New("unexpected HTTP transport")
	}

	dir, err := credentialcli.Dir(cmd)
	if err != nil {
		return endpoint, err
	}

	tofu, _ := cmd.Flags().GetBool("tofu")
	insecure, _ := cmd.Flags().GetBool("insecure")
	if insecure {
		fmt.Fprintln(cmd.ErrOrStderr(), "Warning: --insecure disables device identity verification; saved trust will not be changed.")
	}

	var confirm func(string, string) (bool, error)
	if credentialcli.Interactive(cmd) {
		confirm = func(h, fp string) (bool, error) {
			old, e := (trust.Store{Path: filepath.Join(dir, "known_hosts.json")}).Lookup(h)
			if e != nil {
				return false, e
			}

			message := fmt.Sprintf("Unknown device: %s\nTLS public-key fingerprint: %s", h, fp)
			if old != "" && old != fp {
				message = fmt.Sprintf("Device TLS public key changed: %s\nPreviously trusted: %s\nNew fingerprint: %s", h, old, fp)
			}

			message += "\nVerify this fingerprint using a trusted source.\nAccepting may reuse saved credentials for this hostname.\nTrust this device?"
			return credentialcli.Confirm(cmd, message, false)
		}
	}

	transport.TLSClientConfig = (trust.Store{Path: filepath.Join(dir, "known_hosts.json")}).Config(host, tofu, insecure, confirm, &endpoint.Fingerprint)

	// A credential-free request establishes identity before opening the vault or
	// sending bootstrap credentials. No redirects, and no credentials in URL.
	probeURL := url.URL{Scheme: "https", Host: host, Path: "/auth/whoami"}
	req, err := http.NewRequestWithContext(cmd.Context(), http.MethodGet, probeURL.String(), nil)
	if err != nil {
		return endpoint, err
	}

	probe := &http.Client{
		Transport: transport,
		Timeout:   15 * time.Second,
		CheckRedirect: func(*http.Request, []*http.Request) error {
			return http.ErrUseLastResponse
		},
	}

	resp, err := probe.Do(req)
	if err != nil {
		return endpoint, err
	}

	resp.Body.Close()
	if endpoint.Fingerprint == "" {
		return endpoint, errors.New("no TLS identity observed")
	}

	endpoint.Client = c

	// Lazy opening preserves commands using explicitly supplied credentials when
	// no vault/key exists, but an existing vault must not be silently ignored.
	ref := credentials.Ref{Fingerprint: endpoint.Fingerprint, Username: user}
	var store credentials.Store
	var closeStore func() error
	defer func() {
		if closeStore != nil {
			closeStore()
		}
	}()

	open := func() error {
		if store != nil {
			return nil
		}

		backend, e := credentialcli.Open(cmd.Context(), cmd)
		if e != nil {
			return e
		}

		store = backend
		closeStore = backend.Close
		return nil
	}

	explicit := cmd.Flags().Changed("password")
	record := credentials.Record{Ref: ref, Hostnames: []string{host}}
	if !explicit {
		exists, err := vaultExists(dir)
		if err != nil {
			return endpoint, err
		}

		if exists {
			if err := open(); err != nil {
				return endpoint, err
			}

			record, err = savedCredential(cmd, store, record, host, user, tofu || insecure)
			if err != nil {
				return endpoint, err
			}
		}
	}

	addAlias(&record, host)
	pass := bootstrap
	if !explicit && record.Password != "" {
		pass = record.Password
	}

	// An interrupted change may already have succeeded remotely. Try pending
	// first, then current only on definite invalid/expired credentials.
	if !explicit && record.Pending != "" {
		err = auth.Login(c, host, user, record.Pending)
		if err == nil {
			record.Password = record.Pending
			record.Pending = ""
			if e := store.Put(cmd.Context(), record); e != nil {
				return endpoint, e
			}

			return endpoint, nil
		}

		if !errors.Is(err, auth.ErrInvalidCredentials) && !errors.Is(err, auth.ErrPasswordRenewal) {
			return endpoint, fmt.Errorf("pending credential recovery: %w", err)
		}

		// Retain pending: if the old password is expired, retry this exact change.
	}

	err = auth.Login(c, host, user, pass)
	for attempts := 0; errors.Is(err, auth.ErrInvalidCredentials) && credentialcli.Interactive(cmd) && attempts < 3; attempts++ {
		p, e := credentialcli.Password(cmd, fmt.Sprintf("Enter password for %s@%s: ", user, host))
		if e != nil {
			return endpoint, e
		}

		pass = string(p)
		clear(p)

		err = auth.Login(c, host, user, pass)
	}

	if errors.Is(err, auth.ErrPasswordRenewal) {
		return endpoint, renewPassword(cmd, c, host, user, pass, record, func() (credentials.Store, error) {
			if err := open(); err != nil {
				return nil, err
			}

			return store, nil
		})
	}

	if err != nil {
		return endpoint, err
	}

	if store != nil && record.Password == pass {
		record.Pending = "" // known current worked; stale pending can be discarded
		return endpoint, store.Put(cmd.Context(), record)
	}

	if !credentialcli.Interactive(cmd) {
		return endpoint, nil
	}

	yes, err := credentialcli.Confirm(cmd, "Save this device password in the SSH-key-protected age vault?", false)
	if err != nil {
		return endpoint, err
	}
	if !yes {
		return endpoint, nil
	}

	if err := open(); err != nil {
		return endpoint, err
	}

	record.Password = pass
	record.Pending = ""
	return endpoint, store.Put(cmd.Context(), record)
}

// Hostname fallback is deliberately opt-in at the call site. Ambiguous history
// must not cause multiple account-login attempts or silently select a password.
func hostnameCredential(records []credentials.Record, host, user string) (credentials.Record, error) {
	var match credentials.Record
	found := false
	for _, r := range records {
		if r.Username != user {
			continue
		}

		for _, h := range r.Hostnames {
			if trust.Normalize(h) != trust.Normalize(host) {
				continue
			}

			if found {
				return credentials.Record{}, errors.New("hostname matches multiple saved credential identities; use an explicit --password or resolve the saved records")
			}

			match = r
			found = true
			break
		}
	}

	if !found {
		return credentials.Record{}, credentials.ErrNotFound
	}

	return match, nil
}

func addAlias(r *credentials.Record, host string) {
	for _, h := range r.Hostnames {
		if trust.Normalize(h) == trust.Normalize(host) {
			return
		}
	}

	r.Hostnames = append(r.Hostnames, host)
}

func vaultExists(dir string) (bool, error) {
	_, err := os.Stat(filepath.Join(dir, "vault-identity.json"))
	if errors.Is(err, os.ErrNotExist) {
		_, e := os.Stat(filepath.Join(dir, "passwords.age"))
		if e == nil {
			return false, errors.New("vault identity missing; restore vault-identity.json")
		}

		if !errors.Is(e, os.ErrNotExist) {
			return false, e
		}

		return false, nil
	}

	return err == nil, err
}

// renewPassword saves recovery state before mutation and promotes it only after login.
func renewPassword(cmd *cobra.Command, c *http.Client, host, user, pass string, record credentials.Record, open func() (credentials.Store, error)) error {
	yes, e := credentialcli.Confirm(cmd, "This device requires a new password.\nGenerate and securely save a random password?", true)
	if e != nil {
		return e
	}

	if !yes {
		return errors.New("password renewal declined; no device change made")
	}

	store, e := open()
	if e != nil {
		return fmt.Errorf("cannot save a recoverable password; device unchanged: %w", e)
	}

	ref := record.Ref

	// Reload even with an explicit bootstrap password to preserve any prior record.
	if r, e := store.Get(cmd.Context(), ref); e == nil {
		record = r

		addAlias(&record, host)
	} else if !errors.Is(e, credentials.ErrNotFound) {
		return e
	}

	pending := record.Pending
	if pending == "" {
		pending, e = auth.GeneratePassword()
		if e != nil {
			return e
		}
	}

	if e := auth.CheckPassword(cmd.Context(), c, host, user, pending); e != nil {
		return e
	}

	record.Password = pass
	record.Pending = pending
	if e := store.Put(cmd.Context(), record); e != nil {
		return fmt.Errorf("saving pending password; device unchanged: %w", e)
	}

	if e := auth.ChangePassword(cmd.Context(), c, host, user, pass, pending); e != nil {
		return fmt.Errorf("password change not confirmed; pending password retained (credentials get --fingerprint %s --pending --reveal): %w", ref.Fingerprint, e)
	}

	if e := auth.Login(c, host, user, pending); e != nil {
		return fmt.Errorf("new login not confirmed; pending password retained: %w", e)
	}

	record.Password = pending
	record.Pending = ""
	if e := store.Put(cmd.Context(), record); e != nil {
		return fmt.Errorf("new password works but final save failed; retrieve pending password: %w", e)
	}

	fmt.Fprintln(cmd.ErrOrStderr(), "New password saved in the SSH-key-protected age vault.")
	return nil
}

// savedCredential prefers the observed fingerprint. Hostname fallback is opt-in.
func savedCredential(cmd *cobra.Command, store credentials.Store, fallback credentials.Record, host, user string, allowHostname bool) (credentials.Record, error) {
	record, err := store.Get(cmd.Context(), fallback.Ref)
	if err == nil {
		return record, nil
	}
	if !errors.Is(err, credentials.ErrNotFound) {
		return fallback, err
	}
	if !allowHostname {
		return fallback, nil
	}

	records, err := store.List(cmd.Context())
	if err != nil {
		return fallback, err
	}

	record, err = hostnameCredential(records, host, user)
	if errors.Is(err, credentials.ErrNotFound) {
		return fallback, nil
	}
	if err != nil {
		return fallback, err
	}

	// Keep the old fingerprint record for offline recovery.
	record.Ref = fallback.Ref
	record.Hostnames = []string{host}
	fmt.Fprintln(cmd.ErrOrStderr(), "Using saved credentials matched by hostname for the new TLS fingerprint.")

	return record, nil
}
