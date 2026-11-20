//go:build !windows

package credentials

import (
	"context"
	"net"
	"path/filepath"
	"testing"

	"golang.org/x/crypto/ssh"
	"golang.org/x/crypto/ssh/agent"
)

func TestVaultThroughAgentSocket(t *testing.T) {
	_, key := testKey(t)
	ring := agent.NewKeyring()
	if err := ring.Add(agent.AddedKey{PrivateKey: key}); err != nil {
		t.Fatal(err)
	}

	sock := filepath.Join(t.TempDir(), "agent.sock")
	listener, err := net.Listen("unix", sock)
	if err != nil {
		t.Fatal(err)
	}

	defer listener.Close()
	done := make(chan struct{})
	go func() {
		defer close(done)
		for {
			conn, err := listener.Accept()
			if err != nil {
				return
			}

			go func() {
				defer conn.Close()
				agent.ServeAgent(ring, conn)
			}()
		}
	}()

	t.Setenv("SSH_AUTH_SOCK", sock)
	pub, _ := ssh.NewPublicKey(key.Public())
	opts := KeyOptions{Identity: ssh.FingerprintSHA256(pub)}
	dir := t.TempDir()
	ctx := context.Background()
	s, err := OpenAge(ctx, dir, opts)
	if err != nil {
		t.Fatal(err)
	}

	rec := Record{
		Ref: Ref{
			Fingerprint: "SHA256:device",
			Username:    "admin",
		},
		Password: "agent-only-secret",
	}

	if err := s.Put(ctx, rec); err != nil {
		t.Fatal(err)
	}

	s.Close()
	s, err = OpenAge(ctx, dir, opts)
	if err != nil {
		t.Fatal(err)
	}

	got, err := s.Get(ctx, rec.Ref)
	if err != nil || got.Password != rec.Password {
		t.Fatal("agent vault round trip", err)
	}

	s.Close()
	if err := ring.Remove(pub); err != nil {
		t.Fatal(err)
	}

	if s, err := OpenAge(ctx, dir, opts); err == nil {
		s.Close()
		t.Fatal("unloaded agent key unlocked vault")
	}

	listener.Close()
	<-done
}
