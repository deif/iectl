// Package credentials defines pluggable password storage. Passwords are indexed
// by TLS public-key fingerprint, never by a network-supplied hostname.
// With --insecure the caller explicitly opts out of identity verification.
package credentials

import (
	"context"
	"errors"
)

var ErrNotFound = errors.New("credential not found")

type Ref struct {
	Fingerprint string `json:"fingerprint"`
	Username    string `json:"username"`
}

type Record struct {
	Ref
	Hostnames []string `json:"hostnames"`
	Password  string   `json:"password"`
	Pending   string   `json:"pending,omitempty"`
}

// Store implementations must persist Put before returning success. A pending
// password must remain retrievable when a remote password-change outcome is unknown.
type Store interface {
	Get(context.Context, Ref) (Record, error)
	Put(context.Context, Record) error
	Delete(context.Context, Ref) error
	List(context.Context) ([]Record, error)
}
