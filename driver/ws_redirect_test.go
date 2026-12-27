// SPDX-License-Identifier: BSD-3-Clause

//go:build !js

package driver_test

import (
	"context"
	"errors"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/coder/websocket"

	"github.com/go-wasmcontainers/relay/driver"
)

const secret = "v1.session-token-that-must-not-travel"

// sink counts the requests that reach a place the caller never named, and
// those of them that carry the token.
type sink struct{ hits, leaks atomic.Int32 }

func (s *sink) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	s.hits.Add(1)
	if strings.Contains(r.Header.Get("Sec-WebSocket-Protocol"), secret) {
		s.leaks.Add(1)
	}
	w.WriteHeader(http.StatusForbidden)
}

func redirector(code int, to *string) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, *to, code)
	})
}

func refused(t *testing.T, url string, hc *http.Client, s *sink) {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	sess, err := driver.DialWebSocket(ctx, url, secret, hc)
	if err == nil {
		sess.Close()
		t.Fatal("dial through a redirect succeeded")
	}
	if n, l := s.hits.Load(), s.leaks.Load(); n != 0 || l != 0 {
		t.Errorf("redirect followed: %d requests, %d carrying the token", n, l)
	}
	if strings.Contains(err.Error(), secret) {
		t.Errorf("error carries the token: %v", err)
	}
	for _, want := range []string{"redirect (30", "redirects are refused", "final address"} {
		if !strings.Contains(err.Error(), want) {
			t.Errorf("error does not say %q: %v", want, err)
		}
	}
	if !errors.Is(err, websocket.ErrBadStatus) {
		t.Errorf("error is no longer a bad status: %v", err)
	}
	for _, target := range []string{"localhost:", "/elsewhere"} {
		if strings.Contains(err.Error(), target) {
			t.Errorf("error prints the target: %v", err)
		}
	}
}

func TestDialWebSocketRefusesRedirects(t *testing.T) {
	codes := []int{http.StatusMovedPermanently, http.StatusFound, http.StatusSeeOther,
		http.StatusTemporaryRedirect, http.StatusPermanentRedirect}
	for _, code := range codes {
		t.Run("https to http on another host "+http.StatusText(code), func(t *testing.T) {
			s := &sink{}
			other := httptest.NewServer(s)
			defer other.Close()
			_, port, err := net.SplitHostPort(other.Listener.Addr().String())
			if err != nil {
				t.Fatal(err)
			}
			to := "http://localhost:" + port + "/v1/data"
			front := httptest.NewTLSServer(redirector(code, &to))
			defer front.Close()
			refused(t, "wss://"+front.Listener.Addr().String()+"/v1/data", front.Client(), s)
		})
	}

	t.Run("cross-origin https", func(t *testing.T) {
		s := &sink{}
		other := httptest.NewTLSServer(s)
		defer other.Close()
		to := other.URL + "/v1/data"
		front := httptest.NewTLSServer(redirector(http.StatusTemporaryRedirect, &to))
		defer front.Close()
		refused(t, front.URL, front.Client(), s)
	})

	t.Run("same origin", func(t *testing.T) {
		s := &sink{}
		to := "/elsewhere"
		mux := http.NewServeMux()
		mux.Handle("/v1/data", redirector(http.StatusTemporaryRedirect, &to))
		mux.Handle("/elsewhere", s)
		front := httptest.NewTLSServer(mux)
		defer front.Close()
		refused(t, front.URL+"/v1/data", front.Client(), s)
	})

	t.Run("nil client", func(t *testing.T) {
		s := &sink{}
		other := httptest.NewServer(s)
		defer other.Close()
		to := other.URL
		front := httptest.NewServer(redirector(http.StatusTemporaryRedirect, &to))
		defer front.Close()
		refused(t, front.URL, nil, s)
		if http.DefaultClient.CheckRedirect != nil {
			t.Error("http.DefaultClient was modified")
		}
	})

	t.Run("the caller's CheckRedirect cannot allow it", func(t *testing.T) {
		s := &sink{}
		other := httptest.NewServer(s)
		defer other.Close()
		to := other.URL
		front := httptest.NewServer(redirector(http.StatusTemporaryRedirect, &to))
		defer front.Close()
		var asked atomic.Int32
		hc := &http.Client{Timeout: 10 * time.Second,
			CheckRedirect: func(*http.Request, []*http.Request) error { asked.Add(1); return nil }}
		refused(t, front.URL, hc, s)
		if asked.Load() != 0 {
			t.Error("the caller's CheckRedirect was consulted")
		}
		// The caller's client is as it was: its own function still installed.
		if err := hc.CheckRedirect(nil, nil); err != nil || asked.Load() != 1 {
			t.Error("the caller's client was modified")
		}
	})
}
