// SPDX-License-Identifier: BSD-3-Clause

package cli

import (
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"unicode"
)

// The admin token is added by the transport, on every hop: the client must not
// make a second one.
func TestServerRedirectDoesNotCarryAdminToken(t *testing.T) {
	const token = "admin-token-that-must-not-travel"
	var hits, leaks atomic.Int32
	other := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits.Add(1)
		if r.Header.Get("Authorization") != "" {
			leaks.Add(1)
		}
		w.WriteHeader(http.StatusForbidden)
	}))
	defer other.Close()
	front := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, other.URL+r.URL.Path, http.StatusTemporaryRedirect)
	}))
	defer front.Close()
	file := filepath.Join(t.TempDir(), "token")
	if err := os.WriteFile(file, []byte(token+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	var stderr strings.Builder
	if code := Main([]string{"--server", front.URL, "--token-file", file, "class", "list"}, io.Discard, &stderr); code == 0 {
		t.Fatal("command succeeded through a redirect")
	}
	if n, l := hits.Load(), leaks.Load(); n != 0 || l != 0 {
		t.Errorf("redirect followed: %d requests reached the other server, %d with Authorization", n, l)
	}
	if strings.Contains(stderr.String(), token) {
		t.Errorf("error carries the token: %s", stderr.String())
	}
	for _, want := range []string{"redirect (307)", "redirects are refused", "final address"} {
		if !strings.Contains(stderr.String(), want) {
			t.Errorf("error does not say %q: %s", want, stderr.String())
		}
	}
	if strings.Contains(stderr.String(), other.URL) {
		t.Errorf("error prints the target: %s", stderr.String())
	}
}

// What the server says back is printed: not the token it was sent, no control
// characters, and not at any length.
func TestServerErrorsDoNotEchoAdminToken(t *testing.T) {
	const token = "admin-token-that-must-not-travel"
	echo := "no " + token + strings.Repeat("y", 4000)
	for name, h := range map[string]http.HandlerFunc{
		"error message": func(w http.ResponseWriter, _ *http.Request) {
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(http.StatusUnauthorized)
			_ = json.NewEncoder(w).Encode(map[string]string{"code": "unauthenticated", "message": "\x1b[2J\r\n" + echo})
		},
		"unparsable Location": func(w http.ResponseWriter, _ *http.Request) {
			w.Header().Set("Location", "http://[%zz "+echo)
			w.WriteHeader(http.StatusTemporaryRedirect)
		},
	} {
		t.Run(name, func(t *testing.T) {
			front := httptest.NewServer(h)
			defer front.Close()
			file := filepath.Join(t.TempDir(), "token")
			if err := os.WriteFile(file, []byte(token+"\n"), 0o600); err != nil {
				t.Fatal(err)
			}
			var stderr strings.Builder
			if code := Main([]string{"--server", front.URL, "--token-file", file, "class", "list"}, io.Discard, &stderr); code == 0 {
				t.Fatal("command succeeded")
			}
			msg := strings.TrimSuffix(stderr.String(), "\n")
			if strings.Contains(msg, token) {
				t.Errorf("error carries the token: %q", msg)
			}
			if strings.IndexFunc(msg, func(r rune) bool { return !unicode.IsPrint(r) }) >= 0 {
				t.Errorf("error carries control characters: %q", msg)
			}
			if len(msg) > 1100 {
				t.Errorf("error is %d bytes long", len(msg))
			}
		})
	}
}

// An IPv6 zone takes any text, so the text check alone reads each of these as
// ::1. Only the parsed URL sees the user name, or the host.
func TestIsLoopbackURLBehindAZone(t *testing.T) {
	for _, u := range []string{
		"http://::1%25@127.0.0.1",
		"http://::1%25@evil.example",
	} {
		if isLoopbackURL(u) {
			t.Errorf("isLoopbackURL(%q) = true: it has a user name", u)
		}
	}
	// A lenient url.Parse reads "::1%" as the host here, which is no address.
	t.Setenv("GODEBUG", "urlstrictcolons=0")
	if u := "http://::1%25:80#x"; isLoopbackURL(u) {
		t.Errorf("isLoopbackURL(%q) = true: its host is not an address", u)
	}
}

func TestIsLoopbackURL(t *testing.T) {
	for u, want := range map[string]bool{
		"http://127.0.0.1":        true,
		"http://127.0.0.1:8080/x": true,
		"http://[::1]:8080":       true,
		// Refused by the text check, before this change as well.
		"http://[::1]": false,
		// url.Parse lowers the scheme; the text check does not.
		"HTTP://127.0.0.1":                 false,
		"http://127.0.0.1:80@evil.example": false,
		"http://127.0.0.1@evil.example/":   false,
		"http://user:pw@127.0.0.1:80/":     false,
		"http://127.0.0.1.evil.example":    false,
		"http://evil.example/?a=127.0.0.1": false,
		"http://localhost:80":              false,
		"https://127.0.0.1":                false,
		"127.0.0.1:80":                     false,
		"http://%zz":                       false,
	} {
		if got := isLoopbackURL(u); got != want {
			t.Errorf("isLoopbackURL(%q) = %v, want %v", u, got, want)
		}
	}
}

func TestServerRefusesUserinfo(t *testing.T) {
	var hits atomic.Int32
	evil := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		hits.Add(1)
		w.WriteHeader(http.StatusForbidden)
	}))
	defer evil.Close()
	file := filepath.Join(t.TempDir(), "token")
	if err := os.WriteFile(file, []byte("admin-token\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	host := strings.TrimPrefix(evil.URL, "http://")
	for _, server := range []string{
		"http://127.0.0.1:80@" + host,
		"https://user:pass-word@" + host,
		"https://user:pass-word@%zz",
	} {
		var stderr strings.Builder
		if code := Main([]string{"--server", server, "--token-file", file, "class", "list"}, io.Discard, &stderr); code == 0 {
			t.Fatalf("%s: command succeeded", server)
		}
		if !strings.Contains(stderr.String(), "without a user name or password") {
			t.Errorf("%s: not refused for its user name: %s", server, stderr.String())
		}
		if strings.Contains(stderr.String(), "pass-word") {
			t.Errorf("error carries the password: %s", stderr.String())
		}
	}
	if n := hits.Load(); n != 0 {
		t.Errorf("%d requests reached the server", n)
	}
}
