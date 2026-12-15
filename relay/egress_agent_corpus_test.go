// SPDX-License-Identifier: BSD-3-Clause

package relay

import (
	"flag"
	"os"
	"path/filepath"
	"strconv"
	"testing"
)

var updateAgentCorpus = flag.Bool("update-agent-corpus", false, "rewrite testdata/fuzz/FuzzAgentOnData")

// splitHandshake re-frames the handshake payload of one TLS record as several
// handshake records (RFC 8446 5.1), cutting after each offset.
func splitHandshake(rec []byte, cuts ...int) []byte {
	pay := rec[5:]
	var out []byte
	prev := 0
	for _, c := range append(cuts, len(pay)) {
		frag := pay[prev:c]
		out = append(out, 0x16, 3, 3, byte(len(frag)>>8), byte(len(frag)))
		out = append(out, frag...)
		prev = c
	}
	return out
}

// TestFuzzAgentOnDataCorpus keeps the committed seed corpus of FuzzAgentOnData
// (Go runs every file of it as a test case) and rewrites it on request:
//
//	go test ./relay -run TestFuzzAgentOnDataCorpus -update-agent-corpus
func TestFuzzAgentOnDataCorpus(t *testing.T) {
	dir := filepath.Join("testdata", "fuzz", "FuzzAgentOnData")
	hello := seedHello(t, "api.example.org")
	seeds := map[string]struct {
		b   []byte
		cut uint8
	}{
		"hello-whole":        {hello, 0},
		"hello-by-7":         {hello, 7},
		"hello-by-1":         {hello, 255},
		"hello-other-host":   {seedHello(t, "evil.example.org"), 3},
		"hello-split-record": {splitHandshake(hello, 5, 40), 31},
		"hello-truncated":    {hello[:len(hello)/2], 4},
		"hello-two-in-one":   {append(append([]byte{}, hello...), hello...), 9},
		"http":               {[]byte("GET / HTTP/1.1\r\nHost: api.example.org\r\n\r\n"), 1},
		"huge-record-length": {[]byte{0x16, 3, 1, 0xff, 0xff}, 2},
		"empty-record":       {[]byte{0x16, 3, 1, 0, 0}, 0},
		"alert":              {[]byte{0x15, 3, 3, 0, 2, 2, 40}, 5},
	}
	if *updateAgentCorpus {
		if err := os.MkdirAll(dir, 0o755); err != nil {
			t.Fatal(err)
		}
		for name, s := range seeds {
			body := "go test fuzz v1\n[]byte(" + strconv.Quote(string(s.b)) + ")\nuint8(" + strconv.Itoa(int(s.cut)) + ")\n"
			if err := os.WriteFile(filepath.Join(dir, name), []byte(body), 0o644); err != nil {
				t.Fatal(err)
			}
		}
	}
	for name := range seeds {
		if _, err := os.Stat(filepath.Join(dir, name)); err != nil {
			t.Errorf("corpus file missing (run with -update-agent-corpus): %v", err)
		}
	}
}
