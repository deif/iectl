// Package trust verifies TLS SPKI fingerprints before any credentials are sent.
package trust

import (
	"crypto/sha256"
	"crypto/tls"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"

	"github.com/deif/iectl/internal/localstate"
	"github.com/gofrs/flock"
)

func Fingerprint(spki []byte) string {
	sum := sha256.Sum256(spki)
	return "SHA256:" + base64.RawStdEncoding.EncodeToString(sum[:])
}

func splitAuthority(host string) (name, port string) {
	if name, port, err := net.SplitHostPort(host); err == nil {
		return name, port
	}
	if strings.HasPrefix(host, "[") && strings.HasSuffix(host, "]") {
		host = host[1 : len(host)-1]
	}
	return host, "443"
}

func Normalize(host string) string {
	name, port := splitAuthority(host)
	if ip, err := netip.ParseAddr(name); err == nil {
		// Keep the zone (and its case) so pins on separate links stay separate.
		if ip.Zone() == "" {
			ip = ip.Unmap()
		}
		name = ip.String()
	} else {
		name = strings.TrimSuffix(strings.ToLower(name), ".")
	}
	return net.JoinHostPort(name, port)
}

type Store struct {
	Path string
}

func (s Store) transaction(fn func(map[string]string) error, write bool) error {
	if err := os.MkdirAll(filepath.Dir(s.Path), 0700); err != nil {
		return err
	}

	l := flock.New(s.Path + ".lock")
	if err := l.Lock(); err != nil {
		return err
	}

	defer l.Unlock()
	pins := map[string]string{}
	b, err := os.ReadFile(s.Path)
	if err == nil {
		if err = json.Unmarshal(b, &pins); err != nil {
			return err
		}

		if pins == nil {
			return errors.New("invalid trust store")
		}
	} else if !errors.Is(err, os.ErrNotExist) {
		return err
	}

	if err := fn(pins); err != nil {
		return err
	}

	if write {
		return localstate.WriteJSON(s.Path, pins)
	}

	return nil
}

func (s Store) Lookup(host string) (string, error) {
	var fp string
	err := s.transaction(func(pins map[string]string) error {
		fp = pins[Normalize(host)]
		return nil
	}, false)

	return fp, err
}

// Entry describes a locally pinned endpoint; Hostname includes its HTTPS port.
type Entry struct {
	Hostname    string `json:"hostname"`
	Fingerprint string `json:"fingerprint"`
}

// List reads local trust without contacting devices or opening the password vault.
func (s Store) List() ([]Entry, error) {
	entries := make([]Entry, 0)
	err := s.transaction(func(pins map[string]string) error {
		for host, fp := range pins {
			entries = append(entries, Entry{Hostname: host, Fingerprint: fp})
		}

		return nil
	}, false)

	if err != nil {
		return nil, err
	}

	sort.Slice(entries, func(i, j int) bool {
		return entries[i].Hostname < entries[j].Hostname
	})

	return entries, nil
}

func (s Store) Forget(host string) error {
	return s.transaction(func(pins map[string]string) error {
		delete(pins, Normalize(host))
		return nil
	}, true)
}

func (s Store) remember(host, fp string) error {
	return s.transaction(func(pins map[string]string) error {
		if old := pins[Normalize(host)]; old != "" && old != fp {
			return changed(host, old, fp)
		}

		pins[Normalize(host)] = fp
		return nil
	}, true)
}

// replace records only a specifically approved transition, rejecting concurrent changes.
func (s Store) replace(host, expected, fp string) error {
	return s.transaction(func(pins map[string]string) error {
		current := pins[Normalize(host)]
		if current != expected && current != fp {
			return changed(host, current, fp)
		}

		pins[Normalize(host)] = fp
		return nil
	}, true)
}

func changed(host, old, fp string) error {
	return fmt.Errorf("TLS public key changed for %s\nexpected: %s\npresented: %s\nverify the replacement, then run: iectl trust forget --hostname %s", host, old, fp, host)
}

// Config verifies every TLS handshake using system CA trust first, then TOFU.
// CA-valid connections never consult or update local pins. Insecure observes an
// identity but never records trust. The first observed fingerprint is retained
// for credential lookup; fallback/insecure connections cannot switch keys.
func (s Store) Config(host string, tofu, insecure bool, confirm func(string, string) (bool, error), observed *string) *tls.Config {
	var first string
	var mu sync.Mutex
	verify := func(cs tls.ConnectionState) error {
		mu.Lock()
		defer mu.Unlock()
		if len(cs.PeerCertificates) == 0 {
			return errors.New("server sent no certificate")
		}

		cert := cs.PeerCertificates[0]
		fp := Fingerprint(cert.RawSubjectPublicKeyInfo)
		// InsecureSkipVerify disables Go's built-in verifier so this callback
		// can implement the explicit system-trust-first / TOFU fallback policy.
		var verifyErr error
		if !insecure {
			_, verifyErr = cert.Verify(verifyOptions(cs, host))
		}

		caValid := !insecure && verifyErr == nil
		if !caValid && first != "" && first != fp {
			return changed(host, first, fp)
		}

		if !insecure && !caValid {
			if err := s.verifyPin(host, fp, tofu, confirm, verifyErr); err != nil {
				return err
			}
		}

		if first == "" {
			first = fp
			if observed != nil {
				*observed = fp
			}
		}

		return nil
	}

	return &tls.Config{
		InsecureSkipVerify: true,
		VerifyConnection:   verify,
	}
}

// verifyPin handles only the fallback path after system certificate verification.
func (s Store) verifyPin(host, fp string, tofu bool, confirm func(string, string) (bool, error), verifyErr error) error {
	old, err := s.Lookup(host)
	if err != nil {
		return err
	}

	if old != "" && old == fp {
		return nil // Already enrolled.
	}

	if !tofu {
		if old != "" {
			return changed(host, old, fp)
		}

		return fmt.Errorf("verify TLS certificate (use --tofu to enroll): %w", verifyErr)
	}

	if confirm == nil {
		return errors.New("unknown TLS key; --tofu enrollment requires interactive confirmation")
	}

	ok, err := confirm(host, fp)
	if err != nil {
		return err
	}
	if !ok {
		return errors.New("device trust declined")
	}

	return s.replace(host, old, fp)
}
