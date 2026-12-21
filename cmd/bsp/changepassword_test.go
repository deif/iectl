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
	"sync"
	"testing"

	"github.com/deif/iectl/credentials"
	"github.com/deif/iectl/trust"
	"github.com/spf13/cobra"
	cryptossh "golang.org/x/crypto/ssh"
)

func TestChangePassword(t *testing.T) {
	for _, tc := range []struct {
		name       string
		expired    bool
		explicit   bool
		fromStdin  bool
		noSaved    bool
		failChange bool
		wantErr    string
	}{
		{name: "voluntary change with saved password", fromStdin: true},
		{name: "expired current password uses requested replacement", expired: true, explicit: true, noSaved: true},
		{name: "no factory default fallback", noSaved: true, wantErr: "no usable saved current password"},
		{name: "interrupted change retains pending password", fromStdin: true, failChange: true, wantErr: "pending password retained"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			const old = "current-password"
			const replacement = " my-new-password "
			const user = "operator"
			ctx := context.Background()
			dir := t.TempDir()
			t.Setenv("SSH_AUTH_SOCK", filepath.Join(dir, "absent"))
			_, key, err := ed25519.GenerateKey(rand.Reader)
			if err != nil {
				t.Fatal(err)
			}
			block, err := cryptossh.MarshalPrivateKey(key, "")
			if err != nil {
				t.Fatal(err)
			}
			keyPath := filepath.Join(dir, "id_ed25519")
			if err := os.WriteFile(keyPath, pem.EncodeToMemory(block), 0600); err != nil {
				t.Fatal(err)
			}

			var mu sync.Mutex
			var logins, changes int
			password := old
			srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				mu.Lock()
				defer mu.Unlock()
				if r.URL.Path == "/auth/whoami" {
					w.WriteHeader(http.StatusUnauthorized)
					return
				}
				var body map[string]string
				if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
					t.Error(err)
					w.WriteHeader(http.StatusBadRequest)
					return
				}
				switch r.URL.Path {
				case "/auth/login":
					logins++
					if body["username"] != user || body["password"] != password {
						w.WriteHeader(http.StatusUnauthorized)
						return
					}
					if tc.expired && password == old {
						w.WriteHeader(http.StatusForbidden)
						w.Write([]byte(`{"message":"Password must be renewed"}`))
						return
					}
					w.Header().Set("Authorization", "Bearer mock")
					w.Write([]byte(`{}`))
				case "/auth/password_strength":
					if body["username"] != user || body["password"] != replacement {
						t.Error("strength check did not use the requested account and replacement")
					}
					w.Write([]byte(`{"acceptable":true}`))
				case "/auth/user/" + user + "/password":
					changes++
					if r.Method != http.MethodPatch || body["requesterPassword"] != password || body["password"] != replacement || body["passwordConfirmation"] != replacement {
						t.Error("unexpected change request")
					}
					if !tc.expired && r.Header.Get("Authorization") != "Bearer mock" {
						t.Error("voluntary change was not authenticated")
					}
					password = replacement
					if tc.failChange {
						w.WriteHeader(http.StatusServiceUnavailable)
					}
					w.Write([]byte(`{}`))
				default:
					t.Errorf("unexpected path: %s", r.URL.Path)
					w.WriteHeader(http.StatusNotFound)
				}
			}))
			defer srv.Close()
			host := strings.TrimPrefix(srv.URL, "https://")
			ref := credentials.Ref{Fingerprint: trust.Fingerprint(srv.Certificate().RawSubjectPublicKeyInfo), Username: user}
			keyOpts := credentials.KeyOptions{Identity: keyPath}
			if !tc.noSaved {
				store, err := credentials.OpenAge(ctx, dir, keyOpts)
				if err != nil {
					t.Fatal(err)
				}
				err = store.Put(ctx, credentials.Record{Ref: ref, Password: old})
				store.Close()
				if err != nil {
					t.Fatal(err)
				}
			}

			cmd := &cobra.Command{}
			cmd.SetContext(ctx)
			cmd.SetIn(strings.NewReader(replacement + "\r\n"))
			var stderr bytes.Buffer
			cmd.SetErr(&stderr)
			flags := cmd.Flags()
			flags.StringSlice("target", []string{host}, "")
			flags.String("tofu", ref.Fingerprint, "")
			flags.String("username", user, "")
			flags.String("password", "admin", "")
			flags.String("credential-dir", dir, "")
			flags.String("credential-identity", keyPath, "")
			flags.Bool("interactive", false, "")
			flags.Bool("yes-generate-password", true, "") // Must not trigger automatic renewal.
			flags.Bool("new-password-stdin", tc.fromStdin, "")
			flags.String("new-password", "", "")
			if !tc.fromStdin {
				if err := flags.Set("new-password", replacement); err != nil {
					t.Fatal(err)
				}
			}
			if tc.explicit {
				if err := flags.Set("password", old); err != nil {
					t.Fatal(err)
				}
			}

			err = runChangePassword(cmd, nil)
			if tc.wantErr == "" {
				if err != nil {
					t.Fatal(err)
				}
			} else if err == nil || !strings.Contains(err.Error(), tc.wantErr) {
				t.Fatalf("expected %q, got %v", tc.wantErr, err)
			}
			if strings.Contains(stderr.String(), old) || strings.Contains(stderr.String(), replacement) {
				t.Fatal("command printed a password")
			}
			mu.Lock()
			gotLogins, gotChanges := logins, changes
			mu.Unlock()
			if tc.noSaved && !tc.explicit {
				if gotLogins != 0 || gotChanges != 0 {
					t.Fatal("attempted authentication without a current password")
				}
				return
			}
			if gotChanges != 1 {
				t.Fatalf("password change requests = %d, want 1", gotChanges)
			}
			store, err := credentials.OpenAge(ctx, dir, keyOpts)
			if err != nil {
				t.Fatal(err)
			}
			record, err := store.Get(ctx, ref)
			store.Close()
			if err != nil {
				t.Fatal(err)
			}
			if tc.failChange {
				if record.Password != old || record.Pending != replacement {
					t.Fatal("interrupted change did not retain both passwords")
				}

				cmd.SetIn(strings.NewReader(replacement + "\n"))
				if err := runChangePassword(cmd, nil); err != nil {
					t.Fatal("retry failed:", err)
				}
				mu.Lock()
				gotChanges = changes
				mu.Unlock()
				if gotChanges != 1 {
					t.Fatal("retry repeated the password change")
				}
				store, err = credentials.OpenAge(ctx, dir, keyOpts)
				if err != nil {
					t.Fatal(err)
				}
				record, err = store.Get(ctx, ref)
				store.Close()
				if err != nil {
					t.Fatal(err)
				}
			}
			if record.Password != replacement || record.Pending != "" {
				t.Fatal("vault did not finalize the requested replacement")
			}
		})
	}
}

func TestReadNewPassword(t *testing.T) {
	for _, input := range []string{"", "\r\n", "first\nsecond", strings.Repeat("a", 4097), "\xff\n"} {
		if _, err := readNewPassword(strings.NewReader(input)); err == nil {
			t.Fatal("accepted invalid password input")
		}
	}
	for _, input := range []string{" spaces ", " spaces \n", " spaces \r\n"} {
		if got, err := readNewPassword(strings.NewReader(input)); err != nil || got != " spaces " {
			t.Fatal("failed to preserve password spaces", err)
		}
	}
}
