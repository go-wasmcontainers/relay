// SPDX-License-Identifier: BSD-3-Clause

package cli

import (
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
)

// The admin token is added by the transport, on every hop: the client must not
// make a second one.
func TestServerRedirectDoesNotCarryAdminToken(t *testing.T) {
	const token = "admin-token-that-must-not-travel"
	var hits atomic.Int32
	other := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		hits.Add(1)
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
	if n := hits.Load(); n != 0 {
		t.Errorf("redirect followed: %d requests reached the other server", n)
	}
	if strings.Contains(stderr.String(), token) {
		t.Errorf("error carries the token: %s", stderr.String())
	}
}
