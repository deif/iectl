package trust

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"math/big"
	"os"
	"os/exec"
	"path/filepath"
	"testing"
	"time"
)

// System roots are process-global. Run in a child with forced fallback roots
// to test the production verifier without modifying the machine trust store.
func TestSystemTrustFirst(t *testing.T) {
	if os.Getenv("IECTL_TEST_SYSTEM_ROOTS") != "1" {
		cmd := exec.Command(os.Args[0], "-test.run=^TestSystemTrustFirst$")
		cmd.Env = append(os.Environ(), "IECTL_TEST_SYSTEM_ROOTS=1", "GODEBUG=x509usefallbackroots=1")
		if out, err := cmd.CombinedOutput(); err != nil {
			t.Fatalf("system trust test: %v\n%s", err, out)
		}

		return
	}

	caKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}

	caTemplate := &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{CommonName: "Test CA"},
		NotBefore:             time.Now().Add(-time.Hour),
		NotAfter:              time.Now().Add(time.Hour),
		IsCA:                  true,
		BasicConstraintsValid: true,
		KeyUsage:              x509.KeyUsageCertSign,
	}

	caDER, err := x509.CreateCertificate(rand.Reader, caTemplate, caTemplate, &caKey.PublicKey, caKey)
	if err != nil {
		t.Fatal(err)
	}

	ca, err := x509.ParseCertificate(caDER)
	if err != nil {
		t.Fatal(err)
	}

	roots := x509.NewCertPool()
	roots.AddCert(ca)
	x509.SetFallbackRoots(roots)
	leaf := func(serial int64, expired bool) *x509.Certificate {
		key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
		if err != nil {
			t.Fatal(err)
		}

		end := time.Now().Add(time.Hour)
		if expired {
			end = time.Now().Add(-time.Minute)
		}

		template := &x509.Certificate{
			SerialNumber: big.NewInt(serial),
			DNSNames:     []string{"controller.example.com"},
			NotBefore:    time.Now().Add(-time.Hour),
			NotAfter:     end,
			KeyUsage:     x509.KeyUsageDigitalSignature,
			ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		}

		der, err := x509.CreateCertificate(rand.Reader, template, ca, &key.PublicKey, caKey)
		if err != nil {
			t.Fatal(err)
		}

		cert, err := x509.ParseCertificate(der)
		if err != nil {
			t.Fatal(err)
		}

		return cert
	}

	first, renewed := leaf(2, false), leaf(3, false)
	state := func(cert *x509.Certificate) tls.ConnectionState {
		return tls.ConnectionState{PeerCertificates: []*x509.Certificate{cert, ca}}
	}

	host := "controller.example.com"
	s := Store{Path: filepath.Join(t.TempDir(), "known_hosts.json")}
	if err := s.remember(host, "SHA256:stale-pin"); err != nil {
		t.Fatal(err)
	}

	before, err := os.ReadFile(s.Path)
	if err != nil {
		t.Fatal(err)
	}

	var observed string
	confirm := func(string, string) (bool, error) {
		t.Fatal("CA-valid certificate prompted for TOFU")
		return false, nil
	}

	cfg := s.Config(host, true, false, confirm, &observed)
	if err := cfg.VerifyConnection(state(first)); err != nil {
		t.Fatal("stale pin blocked CA trust", err)
	}

	if err := cfg.VerifyConnection(state(renewed)); err != nil {
		t.Fatal("CA-signed key rotation blocked", err)
	}

	after, err := os.ReadFile(s.Path)
	if err != nil || string(after) != string(before) {
		t.Fatal("CA trust modified pin", err)
	}

	if observed != Fingerprint(first.RawSubjectPublicKeyInfo) {
		t.Fatal("credential fingerprint unexpectedly changed")
	}

	// An explicit fingerprint can replace a pin, but system trust and existing
	// pins must never be fallback paths when the supplied fingerprint differs.
	expected := Fingerprint(first.RawSubjectPublicKeyInfo)
	pinned, err := s.ConfigWithFingerprint(host, expected, nil)
	if err != nil {
		t.Fatal(err)
	}
	if err := pinned.VerifyConnection(state(first)); err != nil {
		t.Fatal("matching fingerprint rejected", err)
	}
	if err := pinned.VerifyConnection(state(renewed)); err == nil {
		t.Fatal("system trust bypassed expected fingerprint")
	}
	wrong, err := s.ConfigWithFingerprint(host, Fingerprint(renewed.RawSubjectPublicKeyInfo), nil)
	if err != nil {
		t.Fatal(err)
	}
	if err := wrong.VerifyConnection(state(first)); err == nil {
		t.Fatal("wrong fingerprint accepted for a previously pinned key")
	}
	if got, err := s.Lookup(host); err != nil || got != expected {
		t.Fatalf("pin = %q, %v; want %q", got, err, expected)
	}

	if err := os.WriteFile(s.Path, []byte("corrupt JSON"), 0600); err != nil {
		t.Fatal(err)
	}

	if err := s.Config(host, false, false, nil, nil).VerifyConnection(state(first)); err != nil {
		t.Fatal("CA trust read corrupt TOFU store", err)
	}

	empty := Store{Path: filepath.Join(t.TempDir(), "new-directory", "known_hosts.json")}
	if err := empty.Config(host, false, false, nil, nil).VerifyConnection(state(first)); err != nil {
		t.Fatal(err)
	}

	if _, err := os.Stat(filepath.Dir(empty.Path)); !os.IsNotExist(err) {
		t.Fatal("CA trust created local state", err)
	}

	if err := empty.Config("wrong.example.com", false, false, nil, nil).VerifyConnection(state(first)); err == nil {
		t.Fatal("hostname validation bypassed")
	}

	if err := empty.Config(host, false, false, nil, nil).VerifyConnection(state(leaf(4, true))); err == nil {
		t.Fatal("expired CA certificate accepted without fallback pin")
	}

	// A CA-invalid certificate can still use an explicitly established TOFU pin.
	expired := leaf(5, true)
	if err := empty.remember(host, Fingerprint(expired.RawSubjectPublicKeyInfo)); err != nil {
		t.Fatal(err)
	}

	if err := empty.Config(host, false, false, nil, nil).VerifyConnection(state(expired)); err != nil {
		t.Fatal("existing TOFU fallback failed", err)
	}
}
