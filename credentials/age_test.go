package credentials

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/pem"
	"errors"
	"io"
	"os"
	"path/filepath"
	"testing"

	"filippo.io/age"
	"golang.org/x/crypto/ssh"
	"golang.org/x/crypto/ssh/agent"
)

func testKey(t *testing.T) (string, ed25519.PrivateKey) {
	t.Helper()

	_, key, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}

	block, err := ssh.MarshalPrivateKey(key, "")
	if err != nil {
		t.Fatal(err)
	}

	path := filepath.Join(t.TempDir(), "key")
	if err := os.WriteFile(path, pem.EncodeToMemory(block), 0600); err != nil {
		t.Fatal(err)
	}

	return path, key
}

// testAgeVault creates a saved, closed vault for persistence and recovery tests.
func testAgeVault(t *testing.T) (string, string, ed25519.PrivateKey, Record) {
	t.Helper()
	t.Setenv("SSH_AUTH_SOCK", filepath.Join(t.TempDir(), "absent"))

	path, key := testKey(t)
	dir := t.TempDir()
	record := Record{
		Ref: Ref{
			Fingerprint: "SHA256:device",
			Username:    "admin",
		},
		Password:  "sensitive-current",
		Pending:   "sensitive-pending",
		Hostnames: []string{"device.local"},
	}

	s, err := OpenAge(context.Background(), dir, KeyOptions{Identity: path})
	if err != nil {
		t.Fatal(err)
	}

	if err := s.Put(context.Background(), record); err != nil {
		s.Close()
		t.Fatal(err)
	}

	if err := s.Close(); err != nil {
		t.Fatal(err)
	}

	return dir, path, key, record
}

func TestAgeStoreRoundTrip(t *testing.T) {
	dir, path, key, record := testAgeVault(t)

	cipher, err := os.ReadFile(filepath.Join(dir, "passwords.age"))
	if err != nil {
		t.Fatal(err)
	}

	if !bytes.HasPrefix(cipher, []byte("age-encryption.org/v1")) {
		t.Fatal("not a standard age file")
	}

	for _, password := range []string{record.Password, record.Pending} {
		if bytes.Contains(cipher, []byte(password)) {
			t.Fatal("plaintext on disk")
		}
	}

	metadata, err := os.ReadFile(filepath.Join(dir, "vault-identity.json"))
	if err != nil {
		t.Fatal(err)
	}

	if bytes.Contains(metadata, []byte("AGE-SECRET")) {
		t.Fatal("secret identity persisted")
	}

	var m IdentityMetadata
	if err := decodeJSON(metadata, &m); err != nil {
		t.Fatal(err)
	}

	signer, err := ssh.NewSignerFromKey(key)
	if err != nil {
		t.Fatal(err)
	}

	id, err := DeriveIdentity(signer, m)
	if err != nil {
		t.Fatal(err)
	}

	// Stock age decrypts the file without a custom stanza or cipher implementation.
	r, err := age.Decrypt(bytes.NewReader(cipher), id)
	if err != nil {
		t.Fatal(err)
	}

	plain, err := io.ReadAll(r)
	if err != nil {
		t.Fatal(err)
	}
	defer clear(plain)

	if !bytes.Contains(plain, []byte(record.Pending)) {
		t.Fatal("pending password missing from decrypted payload")
	}

	// Reopening the store must preserve the recoverable pending password.
	s, err := OpenAge(context.Background(), dir, KeyOptions{Identity: path})
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()

	got, err := s.Get(context.Background(), record.Ref)
	if err != nil {
		t.Fatal(err)
	}

	if got.Password != record.Password || got.Pending != record.Pending {
		t.Fatal("saved passwords changed after reopening")
	}
}

func TestAgeStoreRejectsConcurrentOpen(t *testing.T) {
	dir, path, _, _ := testAgeVault(t)

	s, err := OpenAge(context.Background(), dir, KeyOptions{Identity: path})
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()

	other, err := OpenAge(context.Background(), dir, KeyOptions{Identity: path})
	if err == nil {
		other.Close()
		t.Fatal("concurrent vault open succeeded")
	}
}

func TestAgeStoreRejectsWrongKey(t *testing.T) {
	dir, _, _, _ := testAgeVault(t)
	other, _ := testKey(t)

	s, err := OpenAge(context.Background(), dir, KeyOptions{Identity: other})
	if err == nil {
		s.Close()
		t.Fatal("wrong key accepted")
	}
}

func TestAgeStoreDelete(t *testing.T) {
	dir, path, _, record := testAgeVault(t)
	ctx := context.Background()

	s, err := OpenAge(ctx, dir, KeyOptions{Identity: path})
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()

	if err := s.Delete(ctx, record.Ref); err != nil {
		t.Fatal(err)
	}

	if _, err := s.Get(ctx, record.Ref); !errors.Is(err, ErrNotFound) {
		t.Fatalf("expected ErrNotFound after deletion, got %v", err)
	}
}

func TestAgeStoreRejectsTampering(t *testing.T) {
	dir, path, _, _ := testAgeVault(t)
	vaultPath := filepath.Join(dir, "passwords.age")

	cipher, err := os.ReadFile(vaultPath)
	if err != nil {
		t.Fatal(err)
	}

	cipher[len(cipher)-1] ^= 1
	if err := os.WriteFile(vaultPath, cipher, 0600); err != nil {
		t.Fatal(err)
	}

	// Authentication failures must never recreate an empty vault.
	s, err := OpenAge(context.Background(), dir, KeyOptions{Identity: path})
	if err == nil {
		s.Close()
		t.Fatal("tampering accepted")
	}

	persisted, err := os.ReadFile(vaultPath)
	if err != nil {
		t.Fatal(err)
	}

	if !bytes.Equal(persisted, cipher) {
		t.Fatal("failed unlock modified the vault")
	}
}

func TestAgentDerivesSameAgeIdentity(t *testing.T) {
	_, key := testKey(t)

	signer, err := ssh.NewSignerFromKey(key)
	if err != nil {
		t.Fatal(err)
	}

	m := IdentityMetadata{
		Version:   1,
		PublicKey: string(ssh.MarshalAuthorizedKey(signer.PublicKey())),
		Salt:      bytes.Repeat([]byte{7}, 16),
	}

	local, err := DeriveIdentity(signer, m)
	if err != nil {
		t.Fatal(err)
	}

	ring := agent.NewKeyring()
	if err := ring.Add(agent.AddedKey{PrivateKey: key}); err != nil {
		t.Fatal(err)
	}

	signers, err := ring.Signers()
	if err != nil {
		t.Fatal(err)
	}

	remote, err := DeriveIdentity(signers[0], m)
	if err != nil {
		t.Fatal(err)
	}

	if local.String() != remote.String() {
		t.Fatal("file and agent derive different identities")
	}
}

func TestEncryptedPrivateKey(t *testing.T) {
	t.Setenv("SSH_AUTH_SOCK", filepath.Join(t.TempDir(), "absent"))
	path, key := testKey(t)

	block, err := ssh.MarshalPrivateKeyWithPassphrase(key, "", []byte("passphrase"))
	if err != nil {
		t.Fatal(err)
	}

	if err := os.WriteFile(path, pem.EncodeToMemory(block), 0600); err != nil {
		t.Fatal(err)
	}

	opts := KeyOptions{
		Identity: path,
		Passphrase: func(string) ([]byte, error) {
			return []byte("passphrase"), nil
		},
	}

	if _, _, err := NewIdentity(opts); err != nil {
		t.Fatal(err)
	}
}
