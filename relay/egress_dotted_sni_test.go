// SPDX-License-Identifier: BSD-3-Clause

package relay_test

import (
	"testing"
	"time"

	"github.com/go-wasmcontainers/relay/relay"
)

// rawHello builds one TLS record holding a minimal ClientHello whose only
// extension is server_name with name written as is. crypto/tls cannot send a
// dotted name (it strips the dot), and Node, Chrome and the macOS system Ruby
// and Python do send one for a rooted host.
func rawHello(name string) []byte {
	list := []byte{0, byte(len(name) >> 8), byte(len(name))}
	list = append(list, name...)
	body := append([]byte{byte(len(list) >> 8), byte(len(list))}, list...)
	ext := append([]byte{0, 0, byte(len(body) >> 8), byte(len(body))}, body...)
	h := []byte{3, 3}
	h = append(h, make([]byte, 32)...)
	h = append(h, 0, 0, 2, 0x13, 0x01, 1, 0, byte(len(ext)>>8), byte(len(ext)))
	h = append(h, ext...)
	hs := append([]byte{1, byte(len(h) >> 16), byte(len(h) >> 8), byte(len(h))}, h...)
	return append([]byte{0x16, 3, 1, byte(len(hs) >> 8), byte(len(hs))}, hs...)
}

// A guest that resolved api.example.org and then sends a ClientHello naming
// "api.example.org." (one trailing dot) is forwarded exactly like the undotted
// name; two dots, a lone dot and another host are reset and counted.
func TestEgressDottedSNIReachesTheSameDecision(t *testing.T) {
	x := newEgEnv(t, relay.EgressLimits{ConnectsPerSecond: 1e6})
	_, ep := x.person("ann")
	resolve(t, ep, "api.example.org")

	forwarded := func(name string) bool {
		t.Helper()
		before := x.rawIn.Load()
		denied := x.state().Counters.DeniedTlsName
		c, err := dialRaw(t, ep, apiIP, 443)
		if err != nil {
			t.Fatal(err)
		}
		defer c.Close()
		h := rawHello(name)
		if _, err := c.Write(h); err != nil {
			t.Fatal(err)
		}
		deadline := time.Now().Add(5 * time.Second)
		for time.Now().Before(deadline) {
			if x.rawIn.Load() >= before+int64(len(h)) {
				return true
			}
			if x.state().Counters.DeniedTlsName > denied {
				return false
			}
			time.Sleep(10 * time.Millisecond)
		}
		t.Fatalf("%q: neither forwarded nor counted as refused", name)
		return false
	}
	for _, c := range []struct {
		name string
		want bool
	}{
		{"api.example.org", true},
		{"api.example.org.", true},
		{"API.EXAMPLE.ORG.", true},
		{"api.example.org..", false},
		{".", false},
		{"evil.example.org.", false},
	} {
		if got := forwarded(c.name); got != c.want {
			t.Errorf("sni %q: forwarded %v, want %v", c.name, got, c.want)
		}
	}
}
