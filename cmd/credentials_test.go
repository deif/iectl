package cmd

import (
	"bytes"
	"encoding/json"
	"fmt"
	"strings"
	"testing"

	"github.com/deif/iectl/credentials"
)

func TestCredentialListReveal(t *testing.T) {
	records := []credentials.Record{
		{
			Ref: credentials.Ref{
				Fingerprint: "SHA256:z",
				Username:    "admin",
			},
			Hostnames: []string{"device.local"},
			Password:  "current-secret",
			Pending:   "pending-secret",
		},
		{
			Ref: credentials.Ref{
				Fingerprint: "SHA256:a",
				Username:    "admin",
			},
			Password: "other-secret",
		},
	}

	cases := []struct {
		asJSON bool
		reveal bool
	}{
		{asJSON: false, reveal: false},
		{asJSON: false, reveal: true},
		{asJSON: true, reveal: false},
		{asJSON: true, reveal: true},
	}

	for _, tc := range cases {
		t.Run(fmt.Sprintf("json=%t/reveal=%t", tc.asJSON, tc.reveal), func(t *testing.T) {
			var b bytes.Buffer
			if err := writeCredentialList(&b, records, tc.reveal, tc.asJSON); err != nil {
				t.Fatal(err)
			}

			text := b.String()
			for _, secret := range []string{"current-secret", "pending-secret", "other-secret"} {
				if strings.Contains(text, secret) != tc.reveal {
					t.Fatal("wrong secret visibility")
				}
			}

			if tc.asJSON {
				assertCredentialJSON(t, b.Bytes(), tc.reveal)
				return
			}

			if !tc.reveal {
				return
			}

			if !strings.Contains(text, `password="current-secret"`) || !strings.Contains(text, `pendingPassword="pending-secret"`) {
				t.Fatal("missing secret labels")
			}
		})
	}
}

func TestCredentialListEmpty(t *testing.T) {
	var b bytes.Buffer
	if err := writeCredentialList(&b, nil, true, true); err != nil {
		t.Fatal(err)
	}

	if b.String() != "[]\n" {
		t.Fatal("expected empty JSON array")
	}
}

func assertCredentialJSON(t *testing.T, data []byte, reveal bool) {
	t.Helper()

	var rows []map[string]any
	if err := json.Unmarshal(data, &rows); err != nil {
		t.Fatal(err)
	}

	if rows[0]["fingerprint"] != "SHA256:a" {
		t.Fatal("not sorted")
	}

	for _, field := range []string{"password", "pendingPassword"} {
		_, present := rows[1][field]
		if present != reveal {
			t.Fatalf("unexpected %s visibility", field)
		}
	}

	if _, present := rows[0]["pendingPassword"]; present {
		t.Fatal("nonexistent pending password exposed")
	}

	if rows[1]["pending"] != true || rows[0]["pending"] != false {
		t.Fatal("pending metadata changed")
	}
}
