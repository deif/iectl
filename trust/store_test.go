package trust

import (
	"crypto/tls"
	"crypto/x509"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
)

func TestListTrust(t *testing.T) {
	s := Store{Path: filepath.Join(t.TempDir(), "known_hosts.json")}
	entries, err := s.List()
	if err != nil || entries == nil || len(entries) != 0 {
		t.Fatalf("empty store: %v, %v", entries, err)
	}

	for host, fp := range map[string]string{
		"z.local":      "SHA256:z",
		"A.local.":     "SHA256:a",
		"a.local:8443": "SHA256:alternate",
	} {
		if err := s.remember(host, fp); err != nil {
			t.Fatal(err)
		}
	}

	before, err := os.ReadFile(s.Path)
	if err != nil {
		t.Fatal(err)
	}

	entries, err = s.List()
	if err != nil {
		t.Fatal(err)
	}

	expected := []Entry{
		{Hostname: "a.local:443", Fingerprint: "SHA256:a"},
		{Hostname: "a.local:8443", Fingerprint: "SHA256:alternate"},
		{Hostname: "z.local:443", Fingerprint: "SHA256:z"},
	}

	if !reflect.DeepEqual(entries, expected) {
		t.Fatalf("got %v, want %v", entries, expected)
	}

	after, err := os.ReadFile(s.Path)
	if err != nil || string(before) != string(after) {
		t.Fatal("list mutated pins", err)
	}

	if err := s.Forget("A.local"); err != nil {
		t.Fatal(err)
	}

	entries, err = s.List()
	if err != nil || len(entries) != 2 {
		t.Fatal("forgotten pin listed", err)
	}

	if err := os.WriteFile(s.Path, []byte("invalid JSON"), 0600); err != nil {
		t.Fatal(err)
	}

	if _, err := s.List(); err == nil {
		t.Fatal("corrupt trust store ignored")
	}
}

func TestTOFUAndChangedKey(t *testing.T) {
	s := Store{Path: filepath.Join(t.TempDir(), "known_hosts.json")}
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(200)
	}))
	defer server.Close()
	host := strings.TrimPrefix(server.URL, "https://")
	cert := server.Certificate()
	cs := tls.ConnectionState{PeerCertificates: []*x509.Certificate{cert}}
	var fp string
	calls := 0
	cfg := s.Config(host, true, false, func(h, f string) (bool, error) {
		calls++
		return true, nil
	}, &fp)
	if err := cfg.VerifyConnection(cs); err != nil {
		t.Fatal(err)
	}

	if fp != Fingerprint(cert.RawSubjectPublicKeyInfo) {
		t.Fatal("wrong fingerprint")
	}

	if err := cfg.VerifyConnection(cs); err != nil {
		t.Fatal(err)
	}

	if calls != 1 {
		t.Fatal("prompt repeated")
	}

	// An independent certificate is simulated by a changed SPKI (no signature
	// validation is needed when exercising the pin comparison itself).
	changedCert := *cert
	changedCert.RawSubjectPublicKeyInfo = []byte("different key")
	changed := tls.ConnectionState{PeerCertificates: []*x509.Certificate{&changedCert}}
	fresh := s.Config(host, false, false, func(string, string) (bool, error) {
		t.Fatal("prompted without --tofu")
		return true, nil
	}, nil)
	if err := fresh.VerifyConnection(changed); err == nil || !strings.Contains(err.Error(), "trust forget") {
		t.Fatal("key change accepted", err)
	}

	if err := s.Config(host, false, true, nil, nil).VerifyConnection(changed); err != nil {
		t.Fatal("insecure failed", err)
	}

	saved, err := s.Lookup(host)
	if err != nil || saved != fp {
		t.Fatal("insecure overwrote pin", err)
	}

	if err := s.Config(host, true, false, func(string, string) (bool, error) { return false, nil }, nil).VerifyConnection(changed); err == nil {
		t.Fatal("replacement decline ignored")
	}

	saved, _ = s.Lookup(host)
	if saved != fp {
		t.Fatal("decline replaced pin")
	}

	if err := s.Config(host, true, false, nil, nil).VerifyConnection(changed); err == nil {
		t.Fatal("replacement allowed without confirmation")
	}

	if err := s.Config(host, true, false, func(string, string) (bool, error) { return true, nil }, nil).VerifyConnection(changed); err != nil {
		t.Fatal("approved replacement failed", err)
	}

	saved, _ = s.Lookup(host)
	if saved != Fingerprint(changedCert.RawSubjectPublicKeyInfo) {
		t.Fatal("approved pin not recorded")
	}

	if err := s.Forget(host); err != nil {
		t.Fatal(err)
	}

	if err := s.Config(host, true, false, nil, nil).VerifyConnection(changed); err == nil {
		t.Fatal("noninteractive enrollment allowed")
	}

	if err := s.Config(host, true, false, func(string, string) (bool, error) { return false, nil }, nil).VerifyConnection(changed); err == nil {
		t.Fatal("decline ignored")
	}

	if err := s.Config(host, false, false, nil, nil).VerifyConnection(cs); err == nil {
		t.Fatal("untrusted CA accepted")
	}
}
