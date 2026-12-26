// SPDX-License-Identifier: BSD-3-Clause

package firewall

import (
	"net/netip"
	"testing"
)

// A port that Refuses an address is out of reach for it whatever the rules
// say, port security or not; every other address is decided by the rules.
func TestPortRefuses(t *testing.T) {
	pol := &Policy{Groups: map[string]*Group{"g": {ID: "g", Stateful: true,
		Rules: []Rule{{ID: "r", Direction: Egress}}}}}
	bad := netip.MustParseAddr("10.0.0.1")
	refuses := func(a netip.Addr) string {
		if a == bad {
			return "because"
		}
		return ""
	}
	for _, secured := range []bool{true, false} {
		src := &Port{ID: "s", Addr: netip.MustParseAddr("10.42.0.2"), Groups: []string{"g"}, PortSecurity: secured}
		judge := func(dst netip.Addr) Decision {
			return pol.Evaluate(Flow{Protocol: TCP, Src: netip.AddrPortFrom(src.Addr, 1), Dst: netip.AddrPortFrom(dst, 443)},
				src, &Port{ID: "d", Addr: dst, Refuses: refuses})
		}
		d := judge(bad)
		if d.Allowed || !d.Refused || d.Reason != "the destination is out of reach: because" {
			t.Errorf("secured=%v: refused address: %+v", secured, d)
		}
		if d := judge(netip.MustParseAddr("93.184.216.34")); !d.Allowed || d.Refused {
			t.Errorf("secured=%v: other address: %+v", secured, d)
		}
	}
	// A flow the rules refuse is the rules' refusal, not the port's.
	src := &Port{ID: "s", Addr: netip.MustParseAddr("10.42.0.2"), PortSecurity: true}
	d := pol.Evaluate(Flow{Protocol: TCP, Src: netip.AddrPortFrom(src.Addr, 1), Dst: netip.AddrPortFrom(bad, 443)},
		src, &Port{ID: "d", Addr: bad, Refuses: refuses})
	if d.Allowed || d.Refused {
		t.Errorf("no rule: %+v", d)
	}
}
