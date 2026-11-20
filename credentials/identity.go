package credentials

import (
	"bytes"
	"crypto/rand"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"

	"filippo.io/age"
	"github.com/btcsuite/btcd/btcutil/bech32"
	"golang.org/x/crypto/hkdf"
	"golang.org/x/crypto/ssh"
	"golang.org/x/crypto/ssh/agent"
)

// IdentityMetadata is public information, not a decryption key. Losing it still
// loses access: back up the entire vault directory, not just passwords.age.
type IdentityMetadata struct {
	Version   int    `json:"version"`
	PublicKey string `json:"publicKey"`
	Salt      []byte `json:"salt"`
	Recipient string `json:"recipient"`
}

type KeyOptions struct {
	// Identity is a private-key path, a .pub path (agent only), or SHA256 fingerprint.
	Identity   string
	Passphrase func(string) ([]byte, error)
	Choose     func([]string) (int, error)
}

// DeriveIdentity follows the age-plugin-sshagent v1 derivation (Ed25519 only).
// It never stores the signature or derived age private key. The resulting
// ciphertext uses the standard age format, not a custom encryption scheme.
func DeriveIdentity(signer ssh.Signer, m IdentityMetadata) (*age.X25519Identity, error) {
	if m.Version != 1 || len(m.Salt) != 16 {
		return nil, errors.New("unsupported or malformed vault identity")
	}

	pub, _, _, _, err := ssh.ParseAuthorizedKey([]byte(m.PublicKey))
	if err != nil {
		return nil, err
	}

	if pub.Type() != ssh.KeyAlgoED25519 || !bytes.Equal(pub.Marshal(), signer.PublicKey().Marshal()) {
		return nil, errors.New("vault requires its selected ssh-ed25519 key")
	}

	challenge := append([]byte("age-plugin-sshagent/v1/derive\x00"), m.Salt...)
	sig, err := signer.Sign(rand.Reader, challenge)
	if err != nil {
		return nil, fmt.Errorf("SSH key refused vault unlock: %w", err)
	}

	if sig.Format != ssh.KeyAlgoED25519 {
		return nil, errors.New("unexpected SSH signature format")
	}

	if err := pub.Verify(challenge, sig); err != nil {
		return nil, fmt.Errorf("invalid SSH signature: %w", err)
	}

	fp := sha256.Sum256(pub.Marshal())
	secret := make([]byte, 32)
	info := append([]byte("age-plugin-sshagent/v1/x25519\x00"), fp[:]...)
	derived := hkdf.New(sha256.New, sig.Blob, m.Salt, info)
	_, err = io.ReadFull(derived, secret)
	if err != nil {
		return nil, err
	}

	defer clear(secret)
	bits, err := bech32.ConvertBits(secret, 8, 5, true)
	if err != nil {
		return nil, err
	}

	encoded, err := bech32.Encode("AGE-SECRET-KEY-", bits)
	if err != nil {
		return nil, err
	}

	return age.ParseX25519Identity(strings.ToUpper(encoded))
}

func unlockIdentity(m *IdentityMetadata, opts KeyOptions) (*age.X25519Identity, error) {
	var expected string
	if m != nil && m.Version != 0 {
		pub, _, _, _, err := ssh.ParseAuthorizedKey([]byte(m.PublicKey))
		if err != nil {
			return nil, err
		}

		expected = ssh.FingerprintSHA256(pub)
	}

	selector, privatePath, err := identitySelector(opts.Identity)
	if err != nil {
		return nil, err
	}

	if expected != "" && selector != "" && selector != expected {
		return nil, errors.New("selected SSH key does not match vault identity")
	}

	if expected != "" {
		selector = expected
	}

	candidates, closeAgent, err := agentCandidates(selector)
	if err != nil {
		return nil, err
	}

	if closeAgent != nil {
		defer closeAgent()
	}

	if len(candidates) == 0 {
		signer, err := privateKeyFallback(privatePath, selector, opts)
		if err != nil {
			return nil, err
		}

		candidates = append(candidates, signer)
	}

	chosen := 0
	if len(candidates) > 1 {
		labels := make([]string, len(candidates))
		for i, s := range candidates {
			labels[i] = ssh.FingerprintSHA256(s.PublicKey())
		}

		if opts.Choose == nil {
			return nil, errors.New("multiple Ed25519 agent keys; select one with --credential-identity SHA256:...")
		}

		chosen, err = opts.Choose(labels)
		if err != nil {
			return nil, err
		}

		if chosen < 0 || chosen >= len(candidates) {
			return nil, errors.New("invalid SSH key selection")
		}
	}

	signer := candidates[chosen]
	fresh := m == nil || m.Version == 0
	if m == nil {
		m = &IdentityMetadata{}
	}

	if fresh {
		*m = IdentityMetadata{
			Version:   1,
			PublicKey: string(ssh.MarshalAuthorizedKey(signer.PublicKey())),
			Salt:      make([]byte, 16),
		}

		if _, err := rand.Read(m.Salt); err != nil {
			return nil, err
		}
	}

	id, err := DeriveIdentity(signer, *m)
	if err != nil {
		return nil, err
	}

	if fresh {
		again, err := DeriveIdentity(signer, *m)
		if err != nil {
			return nil, err
		}

		if again.String() != id.String() {
			return nil, errors.New("SSH key produced non-deterministic signatures")
		}

		m.Recipient = id.Recipient().String()
	} else if m.Recipient != id.Recipient().String() {
		return nil, errors.New("SSH key does not derive the expected age recipient")
	}

	return id, nil
}

func identitySelector(identity string) (string, string, error) {
	if identity == "" || strings.HasPrefix(identity, "SHA256:") {
		return identity, "", nil
	}

	b, err := os.ReadFile(identity)
	if err != nil {
		return "", "", err
	}
	defer clear(b)

	if pub, _, _, _, err := ssh.ParseAuthorizedKey(b); err == nil {
		return ssh.FingerprintSHA256(pub), "", nil
	}

	// Encrypted OpenSSH files expose their public key without a passphrase.
	signer, err := ssh.ParsePrivateKey(b)
	if err == nil {
		return ssh.FingerprintSHA256(signer.PublicKey()), identity, nil
	}

	var missing *ssh.PassphraseMissingError
	if errors.As(err, &missing) && missing.PublicKey != nil {
		return ssh.FingerprintSHA256(missing.PublicKey), identity, nil
	}

	return "", "", fmt.Errorf("read SSH identity: %w", err)
}

// Agent signers need the connection until derivation finishes. The caller owns it.
func agentCandidates(selector string) ([]ssh.Signer, func() error, error) {
	conn, err := dialAgent()
	if err != nil {
		return nil, nil, nil // Agent unavailable; allow private-file fallback.
	}

	signers, err := agent.NewClient(conn).Signers()
	if err != nil {
		conn.Close()
		return nil, nil, fmt.Errorf("list agent keys: %w", err)
	}

	var candidates []ssh.Signer
	for _, signer := range signers {
		pub := signer.PublicKey()
		if pub.Type() != ssh.KeyAlgoED25519 {
			continue
		}

		if selector != "" && ssh.FingerprintSHA256(pub) != selector {
			continue
		}

		candidates = append(candidates, signer)
	}

	return candidates, conn.Close, nil
}

// privateKeyFallback reads only the selected file or the default Ed25519 file.
func privateKeyFallback(privatePath, selector string, opts KeyOptions) (ssh.Signer, error) {
	if privatePath == "" && opts.Identity == "" {
		home, e := os.UserHomeDir()
		if e != nil {
			return nil, e
		}

		privatePath = filepath.Join(home, ".ssh", "id_ed25519")
	}

	if privatePath == "" {
		return nil, errors.New("selected Ed25519 key is not available in ssh-agent; load it with ssh-add or select its private file with --credential-identity")
	}

	b, e := os.ReadFile(privatePath)
	if e != nil {
		return nil, fmt.Errorf("no usable Ed25519 agent key; read identity: %w", e)
	}

	signer, e := ssh.ParsePrivateKey(b)
	var missing *ssh.PassphraseMissingError
	if errors.As(e, &missing) && opts.Passphrase != nil {
		pass, pe := opts.Passphrase(privatePath)
		if pe != nil {
			return nil, pe
		}

		signer, e = ssh.ParsePrivateKeyWithPassphrase(b, pass)
		clear(pass)
	}

	clear(b)
	if e != nil {
		return nil, e
	}

	if signer.PublicKey().Type() != ssh.KeyAlgoED25519 {
		return nil, errors.New("vault currently supports ssh-ed25519 only (not RSA, ECDSA, or sk-* keys)")
	}

	if selector != "" && ssh.FingerprintSHA256(signer.PublicKey()) != selector {
		return nil, errors.New("private key does not match vault identity")
	}

	return signer, nil
}

// NewIdentity generates metadata and verifies repeatability before any remote mutation.
func NewIdentity(opts KeyOptions) (IdentityMetadata, *age.X25519Identity, error) {
	var m IdentityMetadata
	id, err := unlockIdentity(&m, opts)
	return m, id, err
}

// Keep JSON decoding bounded and reject trailing documents.
func decodeJSON(b []byte, v any) error {
	d := json.NewDecoder(bytes.NewReader(b))
	d.DisallowUnknownFields()
	if err := d.Decode(v); err != nil {
		return err
	}

	var extra any
	if err := d.Decode(&extra); err != io.EOF {
		return errors.New("trailing vault metadata")
	}

	return nil
}
