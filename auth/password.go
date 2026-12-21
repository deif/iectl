package auth

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
)

// Login authenticates an already configured and identity-verified client.
func Login(c *http.Client, host, user, password string) error {
	base := c.Transport
	if a, ok := base.(*authTransport); ok {
		base = a.RoundTripper
	}

	a := &authTransport{RoundTripper: base}
	if err := a.login(host, user, password); err != nil {
		return err
	}
	c.Transport = a

	return nil
}

func GeneratePassword() (string, error) {
	b := make([]byte, 24)
	if _, err := rand.Read(b); err != nil {
		return "", err
	}

	return base64.RawURLEncoding.EncodeToString(b), nil
}

func passwordRequest(ctx context.Context, c *http.Client, host, path, method string, body any) error {
	b, err := json.Marshal(body)
	if err != nil {
		return err
	}

	// path may already contain an escaped username. Parse it separately so
	// serializing the request escapes the host zone without re-escaping the path.
	u, err := url.ParseRequestURI(path)
	if err != nil {
		return err
	}
	u.Scheme, u.Host = "https", host
	req, err := http.NewRequestWithContext(ctx, method, u.String(), bytes.NewReader(b))
	if err != nil {
		return err
	}

	req.Header.Set("Content-Type", "application/json")

	// Deliberately do not follow redirects with password-bearing requests.
	resp, err := c.Transport.RoundTrip(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()

	var result struct {
		Acceptable *bool  `json:"acceptable"`
		Message    string `json:"message"`
	}
	if err := json.NewDecoder(io.LimitReader(resp.Body, 1<<20)).Decode(&result); err != nil && err != io.EOF {
		return fmt.Errorf("invalid password response (HTTP %d)", resp.StatusCode)
	}

	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("password request returned HTTP %d", resp.StatusCode)
	}

	if result.Acceptable != nil && !*result.Acceptable {
		return fmt.Errorf("device rejected generated password strength")
	}

	return nil
}

func CheckPassword(ctx context.Context, c *http.Client, host, user, password string) error {
	return passwordRequest(ctx, c, host, "/auth/password_strength", http.MethodPost, map[string]string{"username": user, "password": password})
}

func ChangePassword(ctx context.Context, c *http.Client, host, user, old, password string) error {
	return passwordRequest(ctx, c, host, "/auth/user/"+url.PathEscape(user)+"/password", http.MethodPatch, map[string]string{"password": password, "passwordConfirmation": password, "requesterPassword": old})
}
