// SPDX-License-Identifier: BSD-3-Clause

package relay

import (
	"flag"
	"os"
	"path/filepath"
	"strconv"
	"strings"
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

// corpusPayloadLen is the length of the []byte on line idx of a corpus file.
func corpusPayloadLen(t *testing.T, file string, idx int) int {
	t.Helper()
	line := strings.Split(file, "\n")[idx]
	s, err := strconv.Unquote(strings.TrimSuffix(strings.TrimPrefix(line, "[]byte("), ")"))
	if err != nil {
		t.Fatalf("corpus line %q: %v", line, err)
	}
	return len(s)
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
	body := func(name string) string {
		s := seeds[name]
		return "go test fuzz v1\n[]byte(" + strconv.Quote(string(s.b)) + ")\nuint8(" + strconv.Itoa(int(s.cut)) + ")\n"
	}
	if *updateAgentCorpus {
		if err := os.MkdirAll(dir, 0o755); err != nil {
			t.Fatal(err)
		}
		for name := range seeds {
			if err := os.WriteFile(filepath.Join(dir, name), []byte(body(name)), 0o644); err != nil {
				t.Fatal(err)
			}
		}
	}
	// Only the generated files are compared; the fuzzer's own finds live beside
	// them under their hash names and are left alone. A real crypto/tls client
	// draws its key shares outside Config.Rand, so a seed built from one cannot
	// be reproduced byte for byte: it is compared by the length of its payload
	// (the hello's shape is fixed), every other seed exactly.
	for name := range seeds {
		got, err := os.ReadFile(filepath.Join(dir, name))
		want := body(name)
		switch {
		case err != nil:
			t.Errorf("corpus file missing (run with -update-agent-corpus): %v", err)
		case strings.HasPrefix(name, "hello-"):
			if n := corpusPayloadLen(t, string(got), 1); n != len(seeds[name].b) {
				t.Errorf("corpus file %s holds %d bytes, its generator makes %d (run with -update-agent-corpus)", name, n, len(seeds[name].b))
			}
		case string(got) != want:
			t.Errorf("corpus file %s differs from its generator (run with -update-agent-corpus)", name)
		}
	}
}
