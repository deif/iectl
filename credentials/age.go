package credentials

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"

	"filippo.io/age"
	"github.com/deif/iectl/internal/localstate"
	"github.com/gofrs/flock"
)

// AgeStore holds a process lock for its lifetime to serialize entire remote
// password-change transactions, not merely individual local writes.
type AgeStore struct {
	dir      string
	lock     *flock.Flock
	identity *age.X25519Identity
	records  []Record
}

func OpenAge(ctx context.Context, dir string, opts KeyOptions) (*AgeStore, error) {
	if err := os.MkdirAll(dir, 0700); err != nil {
		return nil, err
	}

	lock := flock.New(filepath.Join(dir, "vault.lock"))
	ok, err := lock.TryLock()
	if err != nil {
		return nil, err
	}
	if !ok {
		return nil, errors.New("credential vault is in use by another iectl process")
	}

	s := &AgeStore{dir: dir, lock: lock}
	success := false
	defer func() {
		if !success {
			s.Close()
		}
	}()

	if err := ctx.Err(); err != nil {
		return nil, err
	}

	if err := s.loadIdentity(opts); err != nil {
		return nil, err
	}

	if err := s.load(); err != nil {
		return nil, err
	}

	success = true
	return s, nil
}

func (s *AgeStore) load() error {
	b, err := os.ReadFile(filepath.Join(s.dir, "passwords.age"))
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	if err != nil {
		return err
	}

	r, err := age.Decrypt(bytes.NewReader(b), s.identity)
	if err != nil {
		return fmt.Errorf("unlock age vault: %w", err)
	}

	plaintext, err := io.ReadAll(io.LimitReader(r, 16<<20))
	if err != nil {
		return err
	}
	defer clear(plaintext)

	if err := decodeJSON(plaintext, &s.records); err != nil {
		return fmt.Errorf("vault contents: %w", err)
	}

	return nil
}

func (s *AgeStore) Close() error {
	s.identity = nil

	for i := range s.records {
		s.records[i] = Record{}
	}
	s.records = nil

	return s.lock.Unlock()
}

func (s *AgeStore) Get(ctx context.Context, ref Ref) (Record, error) {
	if err := ctx.Err(); err != nil {
		return Record{}, err
	}

	for _, r := range s.records {
		if r.Ref == ref {
			r.Hostnames = append([]string(nil), r.Hostnames...)
			return r, nil
		}
	}

	return Record{}, ErrNotFound
}

func (s *AgeStore) List(ctx context.Context) ([]Record, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}

	out := make([]Record, 0, len(s.records))
	for _, r := range s.records {
		r.Hostnames = append([]string(nil), r.Hostnames...)
		out = append(out, r)
	}

	return out, nil
}

func (s *AgeStore) Put(ctx context.Context, r Record) error {
	if r.Fingerprint == "" || r.Username == "" {
		return errors.New("credential fingerprint and username required")
	}

	records := append([]Record(nil), s.records...)
	found := false

	for i := range records {
		if records[i].Ref == r.Ref {
			records[i] = r
			found = true
			break
		}
	}

	if !found {
		records = append(records, r)
	}

	return s.save(ctx, records)
}

func (s *AgeStore) Delete(ctx context.Context, ref Ref) error {
	records := make([]Record, 0, len(s.records))

	for _, r := range s.records {
		if r.Ref != ref {
			records = append(records, r)
		}
	}

	if len(records) == len(s.records) {
		return ErrNotFound
	}

	return s.save(ctx, records)
}

func (s *AgeStore) save(ctx context.Context, records []Record) error {
	if err := ctx.Err(); err != nil {
		return err
	}

	if s.identity == nil {
		return errors.New("vault is closed")
	}

	plain, err := json.Marshal(records)
	if err != nil {
		return err
	}
	defer clear(plain)

	var b bytes.Buffer
	w, err := age.Encrypt(&b, s.identity.Recipient())
	if err != nil {
		return err
	}

	if _, err = w.Write(plain); err != nil {
		return err
	}

	if err = w.Close(); err != nil {
		return err
	}

	// Verify that the exact ciphertext about to be saved is recoverable.
	r, err := age.Decrypt(bytes.NewReader(b.Bytes()), s.identity)
	if err != nil {
		return err
	}

	check, err := io.ReadAll(r)
	defer clear(check)
	if err != nil {
		return err
	}

	if !bytes.Equal(check, plain) {
		return errors.New("vault encryption round-trip failed")
	}

	if err := localstate.Write(filepath.Join(s.dir, "passwords.age"), b.Bytes()); err != nil {
		return err
	}

	s.records = records
	return nil
}

func (s *AgeStore) loadIdentity(opts KeyOptions) error {
	metaPath := filepath.Join(s.dir, "vault-identity.json")
	b, err := os.ReadFile(metaPath)
	if errors.Is(err, os.ErrNotExist) {
		return s.createIdentity(metaPath, opts)
	}
	if err != nil {
		return err
	}

	var metadata IdentityMetadata
	if err := decodeJSON(b, &metadata); err != nil {
		return fmt.Errorf("vault identity: %w", err)
	}

	if metadata.Version != 1 {
		return errors.New("unsupported vault identity version")
	}

	s.identity, err = unlockIdentity(&metadata, opts)
	return err
}

func (s *AgeStore) createIdentity(metaPath string, opts KeyOptions) error {
	// Never enroll a new key over ciphertext whose original identity is missing.
	_, err := os.Stat(filepath.Join(s.dir, "passwords.age"))
	if !errors.Is(err, os.ErrNotExist) {
		return errors.New("vault identity missing; restore vault-identity.json from backup")
	}

	metadata, identity, err := NewIdentity(opts)
	if err != nil {
		return err
	}

	s.identity = identity
	return localstate.WriteJSON(metaPath, metadata)
}
