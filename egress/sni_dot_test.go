// SPDX-License-Identifier: BSD-3-Clause

package egress

import (
	"errors"
	"testing"
)

// RFC 6066 3: a HostName has no trailing dot, so a ClientHello naming the
// pinned host with one is refused, while the lookup side (Normalize, Has)
// keeps accepting the rooted spelling a resolver uses.
func TestCheckHelloRefusesTrailingDot(t *testing.T) {
	pinned := []string{"api.example.com"}
	for _, sni := range []string{"api.example.com.", "API.EXAMPLE.COM.", "api.example.com.."} {
		err := CheckHello(pinned, hello(sniExt(sni)))
		if !errors.Is(err, ErrServerNameDot) || !errors.Is(err, ErrServerName) {
			t.Errorf("sni %q: %v, want ErrServerNameDot (an ErrServerName)", sni, err)
		}
	}
	if err := CheckHello(pinned, hello(sniExt("Api.Example.Com"))); err != nil {
		t.Errorf("no dot: %v", err)
	}
	if Normalize("Api.Example.Com.") != "api.example.com" {
		t.Error("Normalize no longer accepts a rooted name")
	}
	a, err := ParseAllowlist([]string{"api.example.com:443"})
	if err != nil {
		t.Fatal(err)
	}
	if !a.Has("api.example.com.", Port) {
		t.Error("Has no longer accepts a rooted name")
	}
}
