// SPDX-License-Identifier: BSD-3-Clause

package relay

import (
	"net/netip"
	"testing"

	"github.com/go-wasmcontainers/relay/auth"
	"github.com/go-wasmcontainers/relay/egress"
	"github.com/go-wasmcontainers/relay/firewall"
	v1 "github.com/go-wasmcontainers/relay/gen/relayv1"
)

// Issue 22: the class firewall refuses, by itself, an outside destination the
// gateway would never dial. The gateway's Authorize (the pin check) is not
// called here at all: only the firewall's verdict is asked.
func TestEgressFirewallAloneRefusesUnreachableDestinations(t *testing.T) {
	refused := []string{
		"127.0.0.1", "10.0.0.1", "172.16.5.5", "192.168.1.1", "169.254.169.254",
		"100.64.0.1", "224.0.0.1", "255.255.255.255", "0.0.0.0",
		"10.42.0.9",    // the class network
		"93.184.216.9", // --egress-deny: the relay's own address
		"::1", "::", "fe80::1", "fc00::1", "ff02::1", "fe80::1%eth0",
		"64:ff9b::7f00:1", "2002:a00:1::1", "2001:db8:ffff::1",
		"2a00:1450::9", // --egress-deny, IPv6
		"::ffff:127.0.0.1", "::ffff:10.0.0.1", "::ffff:169.254.169.254", "::ffff:93.184.216.9",
	}
	// Each denied table row, at its first address.
	v4, v6 := egress.DeniedPrefixes()
	for _, p := range append(v4, v6...) {
		refused = append(refused, p.Addr().String())
	}
	allowed := []string{"93.184.216.34", "::ffff:93.184.216.34", "2606:4700:4700::1111"}

	for _, tpl := range []v1.Template{v1.Template_TEMPLATE_ISOLATED, v1.Template_TEMPLATE_NEUTRON_DEFAULT} {
		t.Run(tpl.String(), func(t *testing.T) {
			k, err := auth.NewKeys()
			if err != nil {
				t.Fatal(err)
			}
			r, err := New(Config{Keys: k, Egress: EgressConfig{Resolver: nopResolver{},
				Deny: []netip.Prefix{netip.MustParsePrefix("93.184.216.9/32"), netip.MustParsePrefix("2a00:1450::9/128")}}})
			if err != nil {
				t.Fatal(err)
			}
			cls, err := r.CreateClass(ClassSpec{Name: "c", Template: tpl, RequireID: true,
				Allowed: []string{"group:g"}, Egress: []string{"api.example.org:443"}})
			if err != nil {
				t.Fatal(err)
			}
			r.mu.Lock()
			defer r.mu.Unlock()
			c := r.classes[cls.Id]
			c.s.Ports["p1"] = &sPort{ID: "p1", Session: "s1", Container: "a", Host: 2,
				Groups: []string{c.s.DefaultSG}, PortSecurity: true}
			judge := func(dst string) firewall.Decision {
				return c.eg.judge(firewall.Flow{Protocol: firewall.TCP,
					Src: netip.MustParseAddrPort("10.42.1.2:40000"),
					Dst: netip.AddrPortFrom(netip.MustParseAddr(dst), 443)}, "p1")
			}
			for _, a := range allowed {
				if d := judge(a); !d.Allowed {
					t.Errorf("%s: refused: %s", a, d.Reason)
				}
			}
			for _, a := range refused {
				if d := judge(a); d.Allowed {
					t.Errorf("%s: the firewall allows it", a)
				}
			}
		})
	}
}
