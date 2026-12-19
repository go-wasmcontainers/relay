// SPDX-License-Identifier: BSD-3-Clause

package egress

import (
	"errors"
	"testing"
)

// RFC 6066 3 gives a HostName no trailing dot, but Node, Chrome and the macOS
// system Ruby and Python send one for a rooted host. Whether the origin answers
// it is its business (Go's crypto/tls server rejects it); the relay forwards.
// A ClientHello with exactly one dot reaches the same decision as the undotted
// name; two dots or a lone dot stay refused.
func TestCheckHelloToleratesOneTrailingDot(t *testing.T) {
	pinned := []string{"api.example.com"}
	for _, c := range []struct {
		sni string
		ok  bool
	}{
		{"api.example.com", true},
		{"api.example.com.", true},
		{"API.EXAMPLE.COM.", true},
		{"other.example.com", false},
		{"other.example.com.", false},
		{"api.example.com..", false},
		{".", false},
	} {
		err := CheckHello(pinned, hello(sniExt(c.sni)))
		if c.ok && err != nil {
			t.Errorf("sni %q: %v, want accepted", c.sni, err)
		}
		if !c.ok && !errors.Is(err, ErrServerName) {
			t.Errorf("sni %q: %v, want ErrServerName", c.sni, err)
		}
	}
	// The same decision for the dotted and the undotted spelling, whatever the
	// pinned set holds (an empty set pins nothing).
	for _, set := range [][]string{nil, {"api.example.com"}, {"other.example.com"}} {
		a := CheckHello(set, hello(sniExt("api.example.com")))
		b := CheckHello(set, hello(sniExt("api.example.com.")))
		if (a == nil) != (b == nil) {
			t.Errorf("pinned %v: undotted %v, dotted %v", set, a, b)
		}
	}
}

// The allowlist gives a dotted lookup the decision of the undotted name, for a
// name it holds and for one it does not.
func TestAllowlistDottedNameSameDecision(t *testing.T) {
	a, err := ParseAllowlist([]string{"api.example.com:443"})
	if err != nil {
		t.Fatal(err)
	}
	for _, n := range []string{"api.example.com", "Api.Example.Com.", "other.example.com", "other.example.com."} {
		undotted := n
		if n[len(n)-1] == '.' {
			undotted = n[:len(n)-1]
		}
		if a.Has(n, Port) != a.Has(undotted, Port) {
			t.Errorf("%q and %q are decided differently", n, undotted)
		}
	}
	if a.Has("api.example.com..", Port) || a.Has(".", Port) {
		t.Error("two dots or a lone dot matched")
	}
}
