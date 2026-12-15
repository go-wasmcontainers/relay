package egress

import "testing"

var ccs = []byte{0x14, 3, 3, 0, 1, 1}

// RFC 8446 5: a change_cipher_spec record may precede the HelloRetryRequest and
// MUST be dropped; it must not make the answer look like "not a retry".
func TestHelloRetryRequestBehindChangeCipherSpec(t *testing.T) {
	hrr := helloRetry()
	for name, stream := range map[string][]byte{
		"whole":     append(append([]byte{}, ccs...), hrr...),
		"split":     append(append([]byte{}, ccs...), splitRecords(hrr, 3, 20)...),
		"split one": append(append([]byte{}, ccs...), splitRecords(hrr, 1)...),
	} {
		if g, d := IsHelloRetryRequest(stream); !g || !d {
			t.Errorf("%s: %v %v, want true true", name, g, d)
		}
		for n := 0; n < len(stream); n++ {
			if g, d := IsHelloRetryRequest(stream[:n]); d && !g {
				t.Errorf("%s: %d bytes decided not-HRR", name, n)
			}
		}
	}
	sh := helloRetry()
	sh[20] ^= 1
	if g, d := IsHelloRetryRequest(append(append([]byte{}, ccs...), sh...)); g || !d {
		t.Errorf("ccs + ordinary ServerHello: %v %v", g, d)
	}
	// Only one is skipped; a second or a malformed one is refused.
	twice := append(append(append([]byte{}, ccs...), ccs...), hrr...)
	if g, d := IsHelloRetryRequest(twice); !g || !d {
		t.Errorf("two ccs: %v %v", g, d)
	}
	for _, bad := range [][]byte{{0x14, 3, 3, 0, 1, 2}, {0x14, 3, 3, 0, 2, 1}, {0x14, 3, 3, 1, 1, 1}} {
		if g, d := IsHelloRetryRequest(append(append([]byte{}, bad...), sh...)); !g || !d {
			t.Errorf("malformed ccs %x before a ServerHello: %v %v", bad, g, d)
		}
	}
	// A CCS cut short decides nothing, whatever follows is not yet seen.
	for n := 1; n < len(ccs); n++ {
		if g, d := IsHelloRetryRequest(ccs[:n]); g || d {
			t.Errorf("%d bytes of a ccs: %v %v", n, g, d)
		}
	}
}

// FuzzIsHelloRetryRequest checks the two properties the relay relies on while
// it reads a stream a few bytes at a time: a decided prefix gives the answer of
// the whole stream, and re-framing a handshake payload into several records
// does not change it.
func FuzzIsHelloRetryRequest(f *testing.F) {
	hrr := helloRetry()
	f.Add(hrr, uint8(0), uint8(0), uint8(0))
	f.Add(hrr, uint8(1), uint8(3), uint8(9))
	f.Add(hrr, uint8(0), uint8(1), uint8(0))
	f.Add(append([]byte{0x14, 3, 3, 0, 1, 1}, hrr...), uint8(0), uint8(0), uint8(0))
	f.Add([]byte{0x17, 3, 3, 0, 0}, uint8(0), uint8(0), uint8(0))
	f.Fuzz(func(t *testing.T, raw []byte, lead, c1, c2 uint8) {
		full, fd := IsHelloRetryRequest(raw)
		for n := 0; n < len(raw); n++ {
			if g, d := IsHelloRetryRequest(raw[:n]); d && (!fd || g != full) {
				t.Fatalf("prefix %d decided %v, whole stream %v %v", n, g, full, fd)
			}
		}
		if len(raw) == 0 || len(raw) > 0xffff {
			return
		}
		// Frame raw as one handshake payload, optionally behind a CCS, then
		// again cut into up to three fragments.
		var head []byte
		if lead&1 == 1 {
			head = ccs
		}
		whole := append(append([]byte{}, head...), 0x16, 3, 3, byte(len(raw)>>8), byte(len(raw)))
		whole = append(whole, raw...)
		a, b := int(c1)%len(raw), int(c2)%len(raw)
		if a > b {
			a, b = b, a
		}
		cuts := []int{0}
		for _, c := range []int{a, b} {
			if c > cuts[len(cuts)-1] {
				cuts = append(cuts, c)
			}
		}
		cuts = append(cuts, len(raw))
		parts := append([]byte{}, head...)
		for i := 0; i+1 < len(cuts); i++ {
			p := raw[cuts[i]:cuts[i+1]]
			parts = append(parts, 0x16, 3, 3, byte(len(p)>>8), byte(len(p)))
			parts = append(parts, p...)
		}
		g1, d1 := IsHelloRetryRequest(whole)
		g2, d2 := IsHelloRetryRequest(parts)
		if g1 != g2 || d1 != d2 {
			t.Fatalf("whole %v %v, split at %v %v %v", g1, d1, cuts, g2, d2)
		}
	})
}
