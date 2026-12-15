// SPDX-License-Identifier: BSD-3-Clause

package relay_test

import (
	"flag"
	"os"
	"path/filepath"
	"strconv"
	"testing"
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
	if *updateEgressCorpus {
		if err := os.MkdirAll(dir, 0o755); err != nil {
			t.Fatal(err)
		}
		for name, s := range seeds {
			body := "go test fuzz v1\nstring(" + strconv.Quote(s.name) + ")\nstring(" + strconv.Quote(s.dst) +
				")\nuint32(" + strconv.FormatUint(uint64(s.port), 10) + ")\n[]byte(" + strconv.Quote(string(s.payload)) + ")\n"
			if err := os.WriteFile(filepath.Join(dir, name), []byte(body), 0o644); err != nil {
				t.Fatal(err)
			}
		}
	}
	for name := range seeds {
		if _, err := os.Stat(filepath.Join(dir, name)); err != nil {
			t.Errorf("corpus file missing (run with -update-egress-corpus): %v", err)
		}
	}
}
