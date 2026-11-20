package bsp

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/json"
	"encoding/pem"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/deif/iectl/credentials"
	"github.com/deif/iectl/trust"
	"github.com/spf13/cobra"
	cryptossh "golang.org/x/crypto/ssh"
)

func TestConnectRenewalAndRecovery(t *testing.T) {
	t.Setenv("SSH_AUTH_SOCK", filepath.Join(t.TempDir(), "absent"))
	_, key, _ := ed25519.GenerateKey(rand.Reader)
	block, _ := cryptossh.MarshalPrivateKey(key, "")
	keyPath := filepath.Join(t.TempDir(), "id_ed25519")
	if err := os.WriteFile(keyPath, pem.EncodeToMemory(block), 0600); err != nil {
		t.Fatal(err)
	}

	dir := t.TempDir()
	password := "admin"
	changes := 0
	failChange := true
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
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
	command := func(input string, interactive bool) *cobra.Command {
		cmd := &cobra.Command{}
		cmd.Flags().String("credential-dir", dir, "")
		cmd.Flags().String("credential-identity", keyPath, "")
		cmd.Flags().Bool("interactive", interactive, "")
		cmd.Flags().Bool("tofu", true, "")
		cmd.Flags().Bool("insecure", false, "")
		cmd.Flags().String("password", "admin", "")
		cmd.SetIn(strings.NewReader(input))
		cmd.SetErr(&bytes.Buffer{})
		cmd.SetContext(context.Background())
		return cmd
	}

	// Remote change succeeds, but its response reports an error: retain pending.
	_, err := connectTarget(command("yes\nyes\n", true), host, "admin", "admin", nil)
	if err == nil || !strings.Contains(err.Error(), "pending password retained") {
		t.Fatal("expected interrupted change", err)
	}

	failChange = false
	s, err := credentials.OpenAge(context.Background(), dir, credentials.KeyOptions{Identity: keyPath})
	if err != nil {
		t.Fatal(err)
	}

	fp := trust.Fingerprint(srv.Certificate().RawSubjectPublicKeyInfo)
	rec, err := s.Get(context.Background(), credentials.Ref{Fingerprint: fp, Username: "admin"})
	if err != nil || rec.Pending != password {
		t.Fatal("pending not recoverable", err)
	}

	s.Close()
	// Next invocation recovers without prompting, using the pending credential.
	ep, err := connectTarget(command("", false), host, "admin", "admin", nil)
	if err != nil {
		t.Fatal(err)
	}

	if ep.Fingerprint != fp || changes != 1 {
		t.Fatal("unexpected identity or repeated password change")
	}

	s, err = credentials.OpenAge(context.Background(), dir, credentials.KeyOptions{Identity: keyPath})
	if err != nil {
		t.Fatal(err)
	}

	defer s.Close()
	rec, err = s.Get(context.Background(), credentials.Ref{Fingerprint: fp, Username: "admin"})
	if err != nil || rec.Pending != "" || rec.Password != password {
		t.Fatal("recovery not finalized", err)
	}
}

func TestDeclinedTrustSendsNoCredentials(t *testing.T) {
	logins := 0
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/auth/login" {
			logins++
		}
	}))
	defer srv.Close()
	cmd := &cobra.Command{}
	cmd.SetContext(context.Background())
	cmd.SetIn(strings.NewReader("no\n"))
	cmd.SetErr(&bytes.Buffer{})
	cmd.Flags().String("credential-dir", t.TempDir(), "")
	cmd.Flags().Bool("interactive", true, "")
	cmd.Flags().Bool("tofu", true, "")
	cmd.Flags().Bool("insecure", false, "")
	_, err := connectTarget(cmd, strings.TrimPrefix(srv.URL, "https://"), "admin", "admin", nil)
	if err == nil || logins != 0 {
		t.Fatal("credentials sent before trust", err)
	}
}
