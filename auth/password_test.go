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
