package auth

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

type roundTripFunc func(*http.Request) (*http.Response, error)

func (f roundTripFunc) RoundTrip(req *http.Request) (*http.Response, error) { return f(req) }

func TestChangePasswordScopedIPv6(t *testing.T) {
	const host = "[fe80::1%Ethernet]:8443"
	c := &http.Client{Transport: roundTripFunc(func(r *http.Request) (*http.Response, error) {
		if r.URL.Host != host || r.URL.EscapedPath() != "/auth/user/a%2Fb%25/password" {
			t.Errorf("unexpected password change URL: %s", r.URL)
		}
		return &http.Response{StatusCode: http.StatusOK, Body: http.NoBody}, nil
	})}
	if err := ChangePassword(context.Background(), c, host, "a/b%", "old", "new"); err != nil {
		t.Fatal(err)
	}
}

func TestScopedIPv6OriginIsolation(t *testing.T) {
	transport := &authTransport{
		host: "[fe80::1%Ethernet]",
		RoundTripper: roundTripFunc(func(r *http.Request) (*http.Response, error) {
			t.Error("sent an authenticated request to a different zone")
			return &http.Response{StatusCode: http.StatusOK, Body: http.NoBody}, nil
		}),
	}
	req, err := http.NewRequest(http.MethodGet, "https://[fe80::1%25ethernet]/status", nil)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := transport.RoundTrip(req); err == nil {
		t.Fatal("accepted a different zone")
	}
}

func TestRenewalAndOriginIsolation(t *testing.T) {
	password := "admin"
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/auth/login":
			var body map[string]string
			json.NewDecoder(r.Body).Decode(&body)
			if body["password"] != password {
				w.WriteHeader(401)
				return
			}

			if password == "admin" {
				w.WriteHeader(403)
				w.Write([]byte(`{"message":"Password must be renewed"}`))
				return
			}

			w.Header().Set("Authorization", "Bearer mock-token")
			w.Write([]byte(`{"username":"admin","passwordExpiryStatus":false}`))
		case "/auth/password_strength":
			w.Write([]byte(`{"acceptable":true,"score":4}`))
		case "/auth/user/admin/password":
			if r.Method != "PATCH" {
				t.Error("wrong method")
			}

			var body map[string]string
			json.NewDecoder(r.Body).Decode(&body)
			if body["requesterPassword"] != password || body["passwordConfirmation"] != body["password"] {
				t.Error("bad change payload")
			}

			password = body["password"]
			w.Write([]byte(`{}`))
		default:
			if r.Header.Get("Authorization") != "Bearer mock-token" {
				t.Error("missing token")
			}

			w.WriteHeader(200)
		}
	}))
	defer srv.Close()
	host := strings.TrimPrefix(srv.URL, "https://")
	c, err := Client(WithInsecure)
	if err != nil {
		t.Fatal(err)
	}

	if err = Login(c, host, "admin", "admin"); !errors.Is(err, ErrPasswordRenewal) {
		t.Fatal(err)
	}

	generated, err := GeneratePassword()
	if err != nil {
		t.Fatal(err)
	}

	if err = CheckPassword(context.Background(), c, host, "admin", generated); err != nil {
		t.Fatal(err)
	}

	if err = ChangePassword(context.Background(), c, host, "admin", "admin", generated); err != nil {
		t.Fatal(err)
	}

	if err = Login(c, host, "admin", generated); err != nil {
		t.Fatal(err)
	}

	resp, err := c.Get(srv.URL + "/status")
	if err != nil {
		t.Fatal(err)
	}

	resp.Body.Close()
	req, _ := http.NewRequest("GET", "https://different.invalid/status", nil)
	if _, err = c.Transport.RoundTrip(req); err == nil {
		t.Fatal("cross-origin token forwarding allowed")
	}

	req, _ = http.NewRequest("GET", "http://"+host+"/status", nil)
	if _, err = c.Transport.RoundTrip(req); err == nil {
		t.Fatal("HTTP downgrade allowed")
	}
}
