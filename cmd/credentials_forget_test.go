package cmd

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/pem"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/deif/iectl/credentials"
	"github.com/spf13/cobra"
	"golang.org/x/crypto/ssh"
)

func TestSelectCredential(t *testing.T) {
	records := []credentials.Record{
		{Ref: credentials.Ref{Fingerprint: "SHA256:first", Username: "admin"}, Hostnames: []string{"device.local"}},
		{Ref: credentials.Ref{Fingerprint: "SHA256:second", Username: "admin"}, Hostnames: []string{"device.local"}},
		{Ref: credentials.Ref{Fingerprint: "SHA256:first", Username: "operator"}, Hostnames: []string{"device.local"}},
	}

	if _, err := selectCredential(records, "device.local", "", "admin"); err == nil {
		t.Fatal("ambiguous hostname accepted")
	}

	record, err := selectCredential(records, "DEVICE.local.", "", "operator")
	if err != nil || record.Username != "operator" {
		t.Fatalf("username selection failed: %v", err)
	}

	record, err = selectCredential(records, "", "SHA256:second", "admin")
	if err != nil || record.Fingerprint != "SHA256:second" {
		t.Fatalf("fingerprint selection failed: %v", err)
	}

	record, err = selectCredential(records, "DEVICE.local.", "SHA256:second", "admin")
	if err != nil || record.Fingerprint != "SHA256:second" {
		t.Fatalf("combined selectors did not resolve ambiguity: %v", err)
	}

	if _, err := selectCredential(records, "other.local", "SHA256:second", "admin"); !errors.Is(err, credentials.ErrNotFound) {
		t.Fatalf("combined selectors ignored hostname mismatch: %v", err)
	}

	if _, err := selectCredential(records, "device.local", "SHA256:absent", "admin"); !errors.Is(err, credentials.ErrNotFound) {
		t.Fatalf("combined selectors ignored fingerprint mismatch: %v", err)
	}

	if _, err := selectCredential(records, "", "SHA256:first", "absent"); !errors.Is(err, credentials.ErrNotFound) {
		t.Fatalf("expected not found, got %v", err)
	}
}

func TestCredentialsForget(t *testing.T) {
	cases := []struct {
		name        string
		multiple    bool
		all         bool
		yes         bool
		interactive bool
		input       string
		deleted     bool
	}{
		{name: "confirmation-required"},
		{name: "confirmed", yes: true, deleted: true},
		{name: "ambiguous-noninteractive", multiple: true},
		{name: "yes-does-not-broaden-scope", multiple: true, yes: true},
		{name: "interactive-yes-does-not-broaden-scope", multiple: true, yes: true, interactive: true},
		{name: "all-needs-confirmation", multiple: true, all: true},
		{name: "all-yes", multiple: true, all: true, yes: true, deleted: true},
		{name: "interactive-accept-all", multiple: true, interactive: true, input: "yes\n", deleted: true},
		{name: "interactive-decline-all", multiple: true, interactive: true, input: "no\n"},
		{name: "interactive-default-declines", multiple: true, interactive: true, input: "\n"},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Setenv("SSH_AUTH_SOCK", filepath.Join(t.TempDir(), "absent"))

			_, key, err := ed25519.GenerateKey(rand.Reader)
			if err != nil {
				t.Fatal(err)
			}

			block, err := ssh.MarshalPrivateKey(key, "")
			if err != nil {
				t.Fatal(err)
			}

			dir := t.TempDir()
			keyPath := filepath.Join(t.TempDir(), "key")
			if err := os.WriteFile(keyPath, pem.EncodeToMemory(block), 0600); err != nil {
				t.Fatal(err)
			}

			ctx := context.Background()
			opts := credentials.KeyOptions{Identity: keyPath}
			record := credentials.Record{
				Ref:       credentials.Ref{Fingerprint: "SHA256:device", Username: "admin"},
				Password:  "current",
				Pending:   "pending",
				Hostnames: []string{"device.local"},
			}

			s, err := credentials.OpenAge(ctx, dir, opts)
			if err != nil {
				t.Fatal(err)
			}

			if err := s.Put(ctx, record); err != nil {
				s.Close()
				t.Fatal(err)
			}
			other := record
			other.Fingerprint = "SHA256:other"
			operator := record
			operator.Username = "operator"

			toSave := []credentials.Record{operator}
			if tc.multiple {
				toSave = append(toSave, other)
			}

			for _, extra := range toSave {
				if err := s.Put(ctx, extra); err != nil {
					s.Close()
					t.Fatal(err)
				}
			}
			s.Close()

			trustPath := filepath.Join(dir, "known_hosts.json")
			pins := []byte(`{"device.local:443":"SHA256:device"}`)
			if err := os.WriteFile(trustPath, pins, 0600); err != nil {
				t.Fatal(err)
			}

			cmd := &cobra.Command{}
			cmd.SetContext(ctx)
			cmd.SetOut(&bytes.Buffer{})
			var prompts bytes.Buffer
			cmd.SetErr(&prompts)
			cmd.SetIn(strings.NewReader(tc.input))
			cmd.Flags().String("credential-dir", dir, "")
			cmd.Flags().String("credential-identity", keyPath, "")
			cmd.Flags().String("hostname", "device.local", "")
			cmd.Flags().String("fingerprint", "", "")
			cmd.Flags().String("username", "admin", "")
			cmd.Flags().Bool("interactive", tc.interactive, "")
			cmd.Flags().Bool("yes", tc.yes, "")
			cmd.Flags().Bool("all", tc.all, "")

			err = runCredentialsForget(cmd, nil)
			if (err == nil) != tc.deleted {
				t.Fatalf("unexpected deletion result: %v", err)
			}

			s, err = credentials.OpenAge(ctx, dir, opts)
			if err != nil {
				t.Fatal(err)
			}
			defer s.Close()

			selected := []credentials.Record{record}
			if tc.multiple {
				selected = append(selected, other)
			}

			for _, expected := range selected {
				got, err := s.Get(ctx, expected.Ref)
				if tc.deleted && !errors.Is(err, credentials.ErrNotFound) {
					t.Fatalf("credential not deleted: %v", err)
				}
				if !tc.deleted && (err != nil || got.Pending != expected.Pending) {
					t.Fatalf("unconfirmed deletion changed recovery state: %v", err)
				}
			}

			if _, err := s.Get(ctx, operator.Ref); err != nil {
				t.Fatal("deleted another username's credentials", err)
			}

			if tc.multiple && tc.interactive && !tc.yes {
				for _, expected := range selected {
					if !strings.Contains(prompts.String(), expected.Fingerprint) {
						t.Fatal("confirmation omitted selected fingerprint")
					}
				}
			}

			persisted, err := os.ReadFile(trustPath)
			if err != nil || !bytes.Equal(persisted, pins) {
				t.Fatal("credential deletion modified trust", err)
			}
		})
	}
}
