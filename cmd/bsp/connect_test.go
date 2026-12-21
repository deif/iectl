package bsp

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"

	"github.com/deif/iectl/auth"
	"github.com/deif/iectl/credentials"
	"github.com/deif/iectl/target"
	"github.com/deif/iectl/trust"
	"github.com/spf13/cobra"
	cryptossh "golang.org/x/crypto/ssh"
)

func TestConnectScopedIPv6Target(t *testing.T) {
	const host = "[fe80::226:77ff:fe0b:f976%enp0s20f0u3]"
	var mu sync.Mutex
	var requests []string
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		requests = append(requests, r.Method+" "+r.URL.Path)
		mu.Unlock()
		switch r.URL.Path {
		case "/auth/whoami":
			if r.Header.Get("Authorization") != "" {
				t.Error("probe sent authentication")
			}
			w.WriteHeader(http.StatusUnauthorized)
		case "/auth/login":
			w.Header().Set("Authorization", "Bearer mock")
		case "/bsp/system/status":
			if r.Header.Get("Authorization") != "Bearer mock" {
				t.Error("status request missing authentication")
			}
			w.Write([]byte(`{"hostname":"test-device"}`))
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer srv.Close()

	cmd := &cobra.Command{}
	cmd.SetContext(context.Background())
	cmd.SetIn(strings.NewReader("yes\nno\n")) // Enroll the test key, but don't save the password.
	cmd.SetErr(&bytes.Buffer{})
	dir := t.TempDir()
	cmd.Flags().String("credential-dir", dir, "")
	cmd.Flags().Bool("interactive", true, "")
	cmd.Flags().String("tofu", "true", "")

	// Force an independent dial for each request and route it to the local TLS
	// server only after checking that net/http preserved the literal zone.
	dial := func(c *http.Client) error {
		tr := c.Transport.(*http.Transport)
		tr.Proxy = nil
		tr.DisableKeepAlives = true
		tr.DialContext = func(ctx context.Context, network, address string) (net.Conn, error) {
			if want := host + ":443"; address != want {
				return nil, fmt.Errorf("dial address %q, want %q", address, want)
			}
			return (&net.Dialer{}).DialContext(ctx, network, srv.Listener.Addr().String())
		}
		return nil
	}
	ep, err := connectTarget(cmd, host, "admin", "admin", []auth.Option{dial})
	if err != nil {
		t.Fatal(err)
	}
	if ep.Hostname != host {
		t.Fatalf("endpoint host %q, want %q", ep.Hostname, host)
	}
	store := trust.Store{Path: filepath.Join(dir, "known_hosts.json")}
	fp, err := store.Lookup(host + ":443")
	if err != nil || fp == "" || fp != ep.Fingerprint {
		t.Fatalf("lookup of scoped pin: %q, %v", fp, err)
	}

	cmd.SetContext(target.NewContext(cmd.Context(), target.Collection{ep}))
	if err := statusCmd.RunE(cmd, nil); err != nil {
		t.Fatal(err)
	}
	mu.Lock()
	defer mu.Unlock()
	if want := []string{"GET /auth/whoami", "POST /auth/login", "GET /bsp/system/status"}; !slices.Equal(requests, want) {
		t.Fatalf("requests %v, want %v", requests, want)
	}
}

func TestConnectRenewal(t *testing.T) {
	for _, tc := range []struct {
		name        string
		interactive bool
		approve     bool
		failSave    bool
		failChange  bool
		wantErr     string
	}{
		{name: "interactive recovery", interactive: true, failChange: true, wantErr: "pending password retained"},
		{name: "unattended enrollment and renewal", approve: true},
		{name: "unattended without approval", wantErr: "pass --yes-generate-password"},
		{name: "unattended save failure", approve: true, failSave: true, wantErr: "saving pending password; device unchanged"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			testConnectRenewal(t, tc.interactive, tc.approve, tc.failSave, tc.failChange, tc.wantErr)
		})
	}
}

func testConnectRenewal(t *testing.T, interactive, approve, failSave, failChange bool, wantErr string) {
	t.Helper()
	t.Setenv("SSH_AUTH_SOCK", filepath.Join(t.TempDir(), "absent"))
	_, key, _ := ed25519.GenerateKey(rand.Reader)
	block, _ := cryptossh.MarshalPrivateKey(key, "")
	keyPath := filepath.Join(t.TempDir(), "id_ed25519")
	if err := os.WriteFile(keyPath, pem.EncodeToMemory(block), 0600); err != nil {
		t.Fatal(err)
	}

	dir := t.TempDir()
	var mu sync.Mutex
	password := "admin"
	changes := 0
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		defer mu.Unlock()
		switch r.URL.Path {
		case "/auth/whoami":
			w.Write([]byte(`{"username":"anonymous"}`))
		case "/auth/login":
			var b map[string]string
			json.NewDecoder(r.Body).Decode(&b)
			if b["password"] != password {
				w.WriteHeader(401)
				return
			}

			if password == "admin" {
				w.WriteHeader(403)
				w.Write([]byte(`{"message":"Password must be renewed"}`))
				return
			}

			w.Header().Set("Authorization", "Bearer mock")
			w.Write([]byte(`{"username":"admin"}`))
		case "/auth/password_strength":
			if failSave {
				// Block the atomic rename after the vault is already open.
				if err := os.Mkdir(filepath.Join(dir, "passwords.age"), 0700); err != nil {
					t.Error(err)
				}
			}
			w.Write([]byte(`{"acceptable":true}`))
		case "/auth/user/admin/password":
			var b map[string]string
			json.NewDecoder(r.Body).Decode(&b)
			// The pending password must be durable BEFORE this request reaches us.
			ciphertext, err := os.ReadFile(filepath.Join(dir, "passwords.age"))
			if err != nil || len(ciphertext) == 0 {
				t.Error("password change before durable save", err)
			}

			password = b["password"]
			changes++
			if failChange {
				w.WriteHeader(503)
				w.Write([]byte(`{}`))
				return
			}

			w.Write([]byte(`{}`))
		default:
			w.WriteHeader(404)
		}
	}))
	defer srv.Close()
	host := strings.TrimPrefix(srv.URL, "https://")
	fp := trust.Fingerprint(srv.Certificate().RawSubjectPublicKeyInfo)
	command := func(input, tofu string, interactive, approve bool) *cobra.Command {
		cmd := &cobra.Command{}
		cmd.Flags().String("credential-dir", dir, "")
		cmd.Flags().String("credential-identity", keyPath, "")
		cmd.Flags().Bool("interactive", interactive, "")
		cmd.Flags().String("tofu", tofu, "")
		cmd.Flags().Bool("insecure", false, "")
		cmd.Flags().Bool("yes-generate-password", approve, "")
		cmd.Flags().String("password", "admin", "")
		cmd.SetIn(strings.NewReader(input))
		cmd.SetErr(&bytes.Buffer{})
		cmd.SetContext(context.Background())
		return cmd
	}

	input, tofu := "", fp
	if interactive {
		input, tofu = "yes\nyes\n", "true"
	}
	_, err := connectTarget(command(input, tofu, interactive, approve), host, "admin", "admin", nil)
	if wantErr == "" {
		if err != nil {
			t.Fatal(err)
		}
	} else if err == nil || !strings.Contains(err.Error(), wantErr) {
		t.Fatalf("expected %q, got %v", wantErr, err)
	}

	pins := trust.Store{Path: filepath.Join(dir, "known_hosts.json")}
	if got, err := pins.Lookup(host); err != nil || got != fp {
		t.Fatalf("device pin = %q, %v; want %q", got, err, fp)
	}

	mu.Lock()
	changed, current := changes, password
	mu.Unlock()
	if !approve && !interactive || failSave {
		if changed != 0 {
			t.Fatal("device password changed without approval or a successful vault save")
		}
		return
	}
	if changed != 1 || current == "" || current == "admin" {
		t.Fatal("expected exactly one change to a generated password")
	}

	s, err := credentials.OpenAge(context.Background(), dir, credentials.KeyOptions{Identity: keyPath})
	if err != nil {
		t.Fatal(err)
	}

	ref := credentials.Ref{Fingerprint: fp, Username: "admin"}
	rec, err := s.Get(context.Background(), ref)
	s.Close()
	if err != nil {
		t.Fatal(err)
	}
	if failChange {
		if rec.Pending != current {
			t.Fatal("pending password not recoverable")
		}
	} else if rec.Pending != "" || rec.Password != current {
		t.Fatal("generated password was not finalized in the vault")
	}

	// The next invocation logs in with the saved password, recovering pending
	// state if necessary. Approval must not rotate a working password.
	ep, err := connectTarget(command("", "false", false, !failChange), host, "admin", "admin", nil)
	if err != nil {
		t.Fatal(err)
	}

	mu.Lock()
	changed = changes
	mu.Unlock()
	if ep.Fingerprint != fp || changed != 1 {
		t.Fatal("unexpected identity or repeated password change")
	}

	s, err = credentials.OpenAge(context.Background(), dir, credentials.KeyOptions{Identity: keyPath})
	if err != nil {
		t.Fatal(err)
	}

	defer s.Close()
	rec, err = s.Get(context.Background(), ref)
	if err != nil || rec.Pending != "" || rec.Password != current {
		t.Fatal("recovery not finalized", err)
	}
}

func TestUntrustedDeviceReceivesNoCredentials(t *testing.T) {
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		t.Error("received HTTP request before trust:", r.URL.Path)
		w.WriteHeader(http.StatusBadRequest)
	}))
	defer srv.Close()
	for _, tc := range []struct {
		name        string
		tofu        string
		interactive bool
		wantErr     string
	}{
		{"declined", "true", true, "device trust declined"},
		{"bare noninteractive", "true", false, "enrollment requires interactive confirmation"},
		{"fingerprint mismatch", trust.Fingerprint([]byte("other key")), false, "fingerprint mismatch"},
		{"malformed fingerprint", "SHA256:bad", false, "invalid --tofu value"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			cmd := &cobra.Command{}
			cmd.SetContext(context.Background())
			cmd.SetIn(strings.NewReader("no\n"))
			cmd.SetErr(&bytes.Buffer{})
			cmd.Flags().String("credential-dir", t.TempDir(), "")
			cmd.Flags().Bool("interactive", tc.interactive, "")
			cmd.Flags().String("tofu", tc.tofu, "")
			cmd.Flags().Bool("yes-generate-password", true, "")
			_, err := connectTarget(cmd, strings.TrimPrefix(srv.URL, "https://"), "admin", "admin", nil)
			if err == nil || !strings.Contains(err.Error(), tc.wantErr) {
				t.Fatalf("expected %q, got %v", tc.wantErr, err)
			}
		})
	}
}
