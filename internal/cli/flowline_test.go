// SPDX-License-Identifier: BSD-3-Clause

package cli

import (
	"strings"
	"testing"

	v1 "github.com/go-wasmcontainers/relay/gen/relayv1"
)

// A refused lookup with no source port names the sender's session; a line with
// a source is unchanged.
func TestFlowLineNamesTheSenderOfALookupWithoutASourcePort(t *testing.T) {
	const tail = " DENY    udp %s -> 0.0.0.0:53 (egress lookup of \"x\" refused: not allowlisted)"
	mk := func() *v1.FlowEvent {
		return &v1.FlowEvent{Verdict: v1.Verdict_VERDICT_DENY, Protocol: v1.Protocol_PROTOCOL_UDP, Dst: "0.0.0.0:53",
			Reason: "egress lookup of \"x\" refused: not allowlisted"}
	}

	none := mk()
	none.Src, none.SrcSession = "invalid AddrPort", "s-6"
	got := flowLine(none)
	if !strings.HasSuffix(got, strings.Replace(tail, "%s", "session s-6", 1)) || strings.Contains(got, "invalid AddrPort") {
		t.Fatalf("no source port: %q", got)
	}

	withSrc := mk()
	withSrc.SrcPortId, withSrc.Src, withSrc.SrcSession = "p-5", "10.42.1.2:0", "s-6"
	got = flowLine(withSrc)
	if !strings.HasSuffix(got, strings.Replace(tail, "%s", "10.42.1.2:0", 1)) || strings.Contains(got, "session") {
		t.Fatalf("a source port: %q", got)
	}
}
