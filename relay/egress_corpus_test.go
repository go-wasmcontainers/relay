// SPDX-License-Identifier: BSD-3-Clause

package relay_test

import (
	"flag"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"

	"github.com/go-wasmcontainers/relay/egress"
)

var updateEgressCorpus = flag.Bool("update-egress-corpus", false, "rewrite testdata/fuzz/FuzzServeEgress")

// TestFuzzServeEgressCorpus keeps the committed seed corpus of FuzzServeEgress
// (Go runs every file of it as a test case) and rewrites it on request:
//
//	go test ./relay -run TestFuzzServeEgressCorpus -update-egress-corpus
func TestFuzzServeEgressCorpus(t *testing.T) {
	dir := filepath.Join("testdata", "fuzz", "FuzzServeEgress")
	hello := clientHello(t, "api.example.org")
	seeds := map[string]struct {
		name, dst string
		port      uint32
		payload   []byte
	}{
		"hello-pinned":       {"api.example.org", "93.184.216.34", 443, hello},
		"hello-wrong-name":   {"api.example.org", "93.184.216.34", 443, clientHello(t, "evil.example.org")},
		"hello-other-host":   {"other.example.org", "93.184.216.35", 443, hello},
		"hello-wrong-port":   {"api.example.org", "93.184.216.34", 80, hello},
		"hello-truncated":    {"api.example.org", "93.184.216.34", 443, hello[:len(hello)-9]},
		"http":               {"evil.example.org", "93.184.216.99", 443, []byte("GET / HTTP/1.1\r\n\r\n")},
		"mapped-loopback":    {"a..b", "::ffff:127.0.0.1", 0, []byte{0x16, 3, 1, 0, 0}},
		"private-address":    {"api.example.org", "10.0.0.1", 443, hello},
		"link-local":         {"api.example.org", "169.254.169.254", 443, hello},
		"garbage-everything": {"\xff\x00", "not-an-ip", 70000, []byte{}},
	}
	body := func(name string) string {
		s := seeds[name]
		return "go test fuzz v1\nstring(" + strconv.Quote(s.name) + ")\nstring(" + strconv.Quote(s.dst) +
			")\nuint32(" + strconv.FormatUint(uint64(s.port), 10) + ")\n[]byte(" + strconv.Quote(string(s.payload)) + ")\n"
	}
	if *updateEgressCorpus {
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
	live := map[string]bool{
		"hello-pinned": true, "hello-wrong-name": true, "hello-other-host": true,
		"hello-wrong-port": true, "hello-truncated": true, "private-address": true, "link-local": true,
	}
	// The host name each live hello asks for ("" = a hello that cannot be read).
	helloSNI := map[string]string{
		"hello-pinned": "api.example.org", "hello-wrong-name": "evil.example.org",
		"hello-other-host": "api.example.org", "hello-wrong-port": "api.example.org",
		"hello-truncated": "", "private-address": "api.example.org", "link-local": "api.example.org",
	}
	for name := range seeds {
		got, err := os.ReadFile(filepath.Join(dir, name))
		switch {
		case err != nil:
			t.Errorf("corpus file missing (run with -update-egress-corpus): %v", err)
		case live[name]:
			lines := strings.Split(string(got), "\n")
			p, uerr := strconv.Unquote(strings.TrimSuffix(strings.TrimPrefix(lines[4], "[]byte("), ")"))
			if want := helloSNI[name]; uerr == nil {
				sni, serr := egress.ClientHelloSNI([]byte(p))
				if want == "" && serr == nil {
					t.Errorf("corpus file %s names %q, its generator makes a hello with no readable name", name, sni)
				} else if want != "" && (serr != nil || sni != want) {
					t.Errorf("corpus file %s names %q (%v), want %q (run with -update-egress-corpus)", name, sni, serr, want)
				}
			}
			if uerr != nil || len(p) != len(seeds[name].payload) || lines[1] != "string("+strconv.Quote(seeds[name].name)+")" ||
				lines[2] != "string("+strconv.Quote(seeds[name].dst)+")" || lines[3] != "uint32("+strconv.FormatUint(uint64(seeds[name].port), 10)+")" {
				t.Errorf("corpus file %s differs from its generator (run with -update-egress-corpus)", name)
			}
		case string(got) != body(name):
			t.Errorf("corpus file %s differs from its generator (run with -update-egress-corpus)", name)
		}
	}
}
