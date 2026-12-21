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
	"strconv"
	"strings"
	"testing"

	"github.com/deif/iectl/credentials"
	"github.com/deif/iectl/trust"
	"github.com/spf13/cobra"
	cryptossh "golang.org/x/crypto/ssh"
)

func TestHostnameCredentialFallback(t *testing.T) {
	for _, mode := range []string{"tofu-accept", "tofu-decline", "insecure", "default", "ambiguous"} {
		t.Run(mode, func(t *testing.T) {
			testHostnameCredentialFallback(t, mode)
		})
	}
}

func testHostnameCredentialFallback(t *testing.T, mode string) {
	t.Helper()

	t.Setenv("SSH_AUTH_SOCK", filepath.Join(t.TempDir(), "absent"))
	_, key, _ := ed25519.GenerateKey(rand.Reader)
	block, _ := cryptossh.MarshalPrivateKey(key, "")
	keyPath := filepath.Join(t.TempDir(), "key")
	if err := os.WriteFile(keyPath, pem.EncodeToMemory(block), 0600); err != nil {
		t.Fatal(err)
	}

	logins := 0
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/auth/login" {
			logins++
			var body map[string]string
			json.NewDecoder(r.Body).Decode(&body)
			if body["password"] != "saved-password" {
				t.Error("hostname password not used")
				w.WriteHeader(401)
				return
			}

			w.Header().Set("Authorization", "Bearer test")
		}

		w.Write([]byte(`{}`))
	}))
	defer server.Close()
	host := strings.TrimPrefix(server.URL, "https://")
	dir := t.TempDir()
	ctx := context.Background()
	s, err := credentials.OpenAge(ctx, dir, credentials.KeyOptions{Identity: keyPath})
	if err != nil {
		t.Fatal(err)
	}

	old := credentials.Record{
		Ref: credentials.Ref{
			Fingerprint: "SHA256:old",
			Username:    "admin",
		},
		Hostnames: []string{host},
		Password:  "saved-password",
	}

	if err := s.Put(ctx, old); err != nil {
		t.Fatal(err)
	}

	if mode == "ambiguous" {
		other := old
		other.Fingerprint = "SHA256:other"
		if err := s.Put(ctx, other); err != nil {
			t.Fatal(err)
		}
	}

	s.Close()
	pins, _ := json.Marshal(map[string]string{trust.Normalize(host): old.Fingerprint})
	if err := os.WriteFile(filepath.Join(dir, "known_hosts.json"), pins, 0600); err != nil {
		t.Fatal(err)
	}

	cmd := &cobra.Command{}
	cmd.SetContext(ctx)
	cmd.SetErr(&bytes.Buffer{})
	input := "yes\n"
	if mode == "tofu-decline" {
		input = "no\n"
	}

	cmd.SetIn(strings.NewReader(input))
	cmd.Flags().String("credential-dir", dir, "")
	cmd.Flags().String("credential-identity", keyPath, "")
	cmd.Flags().String("password", "admin", "")
	cmd.Flags().String("tofu", strconv.FormatBool(strings.HasPrefix(mode, "tofu") || mode == "ambiguous"), "")
	cmd.Flags().Bool("insecure", mode == "insecure", "")
	cmd.Flags().Bool("interactive", mode != "insecure", "")
	_, err = connectTarget(cmd, host, "admin", "admin", nil)
	success := mode == "tofu-accept" || mode == "insecure"
	if success && (err != nil || logins != 1) {
		t.Fatal("fallback failed", err, logins)
	}

	if !success && (err == nil || logins != 0) {
		t.Fatal("credentials sent without consent or ambiguity resolved", err, logins)
	}

	s, err = credentials.OpenAge(ctx, dir, credentials.KeyOptions{Identity: keyPath})
	if err != nil {
		t.Fatal(err)
	}

	defer s.Close()
	if _, err := s.Get(ctx, old.Ref); err != nil {
		t.Fatal("old recovery record lost", err)
	}

	if success {
		fp := trust.Fingerprint(server.Certificate().RawSubjectPublicKeyInfo)
		record, err := s.Get(ctx, credentials.Ref{Fingerprint: fp, Username: "admin"})
		if err != nil || record.Password != old.Password {
			t.Fatal("new fingerprint not saved", err)
		}
	}
}
