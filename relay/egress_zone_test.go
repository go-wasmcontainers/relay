package relay_test

import (
	"context"
	"net"
	"net/netip"
	"strings"
	"testing"
	"time"

	v1 "github.com/go-wasmcontainers/relay/gen/relayv1"
	"github.com/go-wasmcontainers/relay/relay"
)

// flowTexts returns every string of every flow event the class has logged.
func flowTexts(t *testing.T, x *egEnv) []string {
	t.Helper()
	var out []string
	wctx, cancel := context.WithTimeout(context.Background(), 300*time.Millisecond)
	defer cancel()
	_ = x.r.WatchFlows(wctx, x.class.Id, "", false, 10000, func(ev *v1.FlowEvent) error {
		out = append(out, ev.Src, ev.Dst, ev.Reason)
		return nil
	})
	return out
}

// lookupEvents returns the class's logged refused lookups, as events.
func lookupEvents(t *testing.T, x *egEnv) []*v1.FlowEvent {
	t.Helper()
	var out []*v1.FlowEvent
	wctx, cancel := context.WithTimeout(context.Background(), 300*time.Millisecond)
	defer cancel()
	_ = x.r.WatchFlows(wctx, x.class.Id, "", false, 10000, func(ev *v1.FlowEvent) error {
		if strings.Contains(ev.Reason, "egress lookup") {
			out = append(out, ev)
		}
		return nil
	})
	return out
}

// The reason of a refused lookup can be the resolver's own error text, which a
// name the guest chose can shape. It reaches the flow log, and so the teacher's
// page, only cleaned and bounded: no markup, quote, ampersand or control byte.
func TestEgressRefusedLookupReasonIsCleanedAndBounded(t *testing.T) {
	x := newEgEnv(t, relay.EgressLimits{LookupsPerSecond: 1e6})
	_, ann := x.person("ann")
	hostile := "<img src=x onerror=alert(1)> \"q\" &amp; \x1b[31m\n" + strings.Repeat("A", 400)
	x.dns.mu.Lock()
	delete(x.dns.m, "other.example.org")
	x.dns.errText = hostile
	x.dns.mu.Unlock()
	resolve(t, ann, "other.example.org")
	got := lookupEvents(t, x)
	if len(got) != 1 {
		t.Fatalf("logged lookups: %v", got)
	}
	_, r, ok := strings.Cut(got[0].Reason, "refused: ") // the relay's own frame has quotes
	if !ok {
		t.Fatalf("unexpected reason %q", got[0].Reason)
	}
	if strings.ContainsAny(r, "<>\"&\x1b\n") {
		t.Errorf("reason carries markup or control bytes: %q", r)
	}
	if !strings.Contains(r, "onerror=alert(1)") {
		t.Errorf("the resolver's words are gone, the test checks nothing: %q", r)
	}
	if len(r) > 200+len("...") {
		t.Errorf("reason is not bounded (%d bytes): %q", len(r), r)
	}
}

// A refused lookup is logged under the sender's own port, and only under it:
// the port id is the guest's word, and a foreign or invented one would put the
// guest's text in another member's log as that member's lookup, or store an
// id of any size and shape in the log the teacher reads.
func TestEgressRefusedLookupIsLoggedUnderTheSendersPortOnly(t *testing.T) {
	x := newEgEnv(t, relay.EgressLimits{LookupsPerSecond: 1e6})
	_, ann := x.person("ann")
	_, mal := x.person("mallory")
	annID, malID := ann.Port().Id, mal.Port().Id
	if annID == malID {
		t.Fatal("two members share a port id")
	}
	// send resolves a name as the endpoint, but claiming another port id.
	send := func(claim, name string) {
		t.Helper()
		own := mal.Port().Id
		mal.Port().Id = claim
		defer func() { mal.Port().Id = own }()
		resolve(t, mal, name)
	}

	// The owner's own refused lookup is still logged, under its own port.
	send(malID, "own.example.net")
	got := lookupEvents(t, x)
	if len(got) != 1 || got[0].SrcPortId != malID || got[0].SrcSession == "" {
		t.Fatalf("the owner's refused lookup: %v", got)
	}

	// Another member's id, with a chosen name: nothing under the victim.
	send(annID, "SECRET note from mallory")
	// An id that matches no port, long and with markup: stored nowhere.
	huge := "<b>" + strings.Repeat("x", 5000) + "\nfake"
	send(huge, "second.example.net")
	send("", "third.example.net")
	all := lookupEvents(t, x)
	// Four lookups, four events, each attributed to the one who sent it: the
	// session comes from the connection, so the teacher can tell who filled the
	// log even when the port id was foreign, invented or empty.
	if len(all) != 4 {
		t.Fatalf("four refused lookups logged %d events: %v", len(all), all)
	}
	empty := 0
	for _, ev := range all {
		if ev.SrcSession != mal.Port().SessionId {
			t.Fatalf("a refused lookup is attributed to session %q, not its sender %q: %v", ev.SrcSession, mal.Port().SessionId, ev)
		}
		if ev.SrcPortId == annID {
			t.Fatalf("the victim's log carries a lookup it never made: %v", ev)
		}
		if ev.SrcPortId == "" {
			empty++
		} else if ev.SrcPortId != malID {
			t.Fatalf("a refused lookup is logged under port %.40q", ev.SrcPortId)
		}
	}
	if empty != 3 {
		t.Fatalf("%d refused lookups have no source port, want 3", empty)
	}
	// The victim's own filtered view (a student's watch) shows none of them.
	var seen []*v1.FlowEvent
	wctx, cancel := context.WithTimeout(context.Background(), 300*time.Millisecond)
	defer cancel()
	_ = x.r.WatchFlows(wctx, x.class.Id, ann.Port().SessionId, false, 10000, func(ev *v1.FlowEvent) error {
		seen = append(seen, ev)
		return nil
	})
	for _, ev := range seen {
		if strings.Contains(ev.Reason, "egress lookup") {
			t.Fatalf("the victim's filtered view carries a lookup it never made: %v", ev)
		}
	}
}

// A guest that dials an address with a zone must not be able to put text in
// front of the other members: a zone is free text after the '%', and netip
// accepts any of it. The destination is refused at the door, before anything
// is shown, logged or counted.
func TestEgressZoneTextIsNeverShown(t *testing.T) {
	const secret = "SECRET note to all"
	x := newEgEnv(t, relay.EgressLimits{})
	_, ep := x.person("ann")
	for _, a := range []string{"fe80::1%" + secret, "2001:db8::1%" + secret, "2606:4700::1111%" + secret, "::ffff:1.2.3.4%" + secret} {
		ip := netip.MustParseAddr(a)
		if ip.Zone() == "" {
			t.Fatalf("%q lost its zone", a)
		}
		if c, err := dialRaw(t, ep, ip, 443); err == nil {
			c.Close()
			t.Fatalf("%q was dialled", a)
		}
	}
	st := x.state().Counters
	if strings.Contains(st.LastDeniedHost, "SECRET") || strings.Contains(st.LastDeniedReason, "SECRET") {
		t.Fatalf("every member is shown the guest's zone: host %q, reason %q", st.LastDeniedHost, st.LastDeniedReason)
	}
	for _, s := range flowTexts(t, x) {
		if strings.Contains(s, "SECRET") {
			t.Fatalf("the flow log carries the guest's zone: %q", s)
		}
	}
	// The same text as a NAME to look up: not echoed as an address, not shown.
	if got := resolve(t, ep, "fe80::1%"+secret); len(got) != 0 {
		t.Fatalf("a zoned literal was answered: %v", got)
	}
	st = x.state().Counters
	// A lookup lower-cases the name: compare without case, or a leak reads "secret".
	if strings.Contains(strings.ToUpper(st.LastDeniedHost), "SECRET") || strings.Contains(strings.ToUpper(st.LastDeniedReason), "SECRET") {
		t.Fatalf("a looked-up zone is shown: host %q, reason %q", st.LastDeniedHost, st.LastDeniedReason)
	}
	for _, s := range flowTexts(t, x) {
		if strings.Contains(strings.ToUpper(s), "SECRET") && !strings.Contains(s, "egress lookup of") {
			t.Fatalf("the flow log carries the guest's zone outside a lookup line: %q", s)
		}
	}
	// A refusal at the door counts as nothing the allowlist or the pins judged.
	if st.Allowed != 0 {
		t.Fatalf("allowed counter %d", st.Allowed)
	}
}

// A datagram to a zoned address is dropped at the door too: it is not counted
// as outside UDP (the drop counter would move, and the zone would reach the
// class map's lookup).
func TestEgressZonedDatagramIsNotCounted(t *testing.T) {
	x := newEgEnv(t, relay.EgressLimits{})
	_, ep := x.person("ann")
	pc, err := ep.ListenPacket(ctx(t), "udp", 0)
	if err != nil {
		t.Fatal(err)
	}
	defer pc.Close()
	zoned := net.UDPAddrFromAddrPort(netip.AddrPortFrom(netip.MustParseAddr("2001:db8::1%a note"), 443))
	for i := 0; i < 3; i++ {
		pc.WriteTo([]byte("quic"), zoned)
	}
	// Datagrams are handled in order: once the plain one is counted, the
	// zoned ones before it were handled and counted nothing.
	pc.WriteTo([]byte("quic"), net.UDPAddrFromAddrPort(netip.AddrPortFrom(apiIP, 443)))
	eventually(t, "udp counted", func() bool { return x.state().Counters.DroppedUdp >= 1 })
	if got := x.state().Counters.DroppedUdp; got != 1 {
		t.Fatalf("dropped udp %d, want 1 (the plain one)", got)
	}
}

// The flow log shows a refused lookup's name as it was judged: a name ending in
// two dots is not "name." (it used to lose a dot here, after the allowlist had
// refused it for having two).
func TestEgressLookupLogKeepsTheDots(t *testing.T) {
	x := newEgEnv(t, relay.EgressLimits{LookupsPerSecond: 1e6})
	_, ep := x.person("ann")
	resolve(t, ep, "Nope.example.net..")
	resolve(t, ep, "nope.example.net.")
	var got []string
	for _, s := range flowTexts(t, x) {
		if strings.Contains(s, "egress lookup") {
			got = append(got, s)
		}
	}
	want := []string{
		`egress lookup of "Nope.example.net.." refused: not allowlisted`,
		`egress lookup of "nope.example.net." refused: not allowlisted`,
	}
	if len(got) != 2 || got[0] != want[0] || got[1] != want[1] {
		t.Fatalf("flow log %q, want %q", got, want)
	}
}
