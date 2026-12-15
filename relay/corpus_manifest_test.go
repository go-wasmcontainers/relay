// SPDX-License-Identifier: BSD-3-Clause

package relay

import (
	"crypto/sha256"
	"encoding/hex"
	"flag"
	"io/fs"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
)

var updateCorpusManifest = flag.Bool("update-corpus-manifest", false, "rewrite testdata/fuzz/MANIFEST.sha256")

const corpusManifest = "testdata/fuzz/MANIFEST.sha256"

// corpusHashes is the sha256 of every file under testdata/fuzz (the manifest
// itself excepted), keyed by its slash path relative to testdata/fuzz.
func corpusHashes(t *testing.T) map[string]string {
	t.Helper()
	root := filepath.Join("testdata", "fuzz")
	out := map[string]string{}
	err := filepath.WalkDir(root, func(p string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if d.IsDir() || filepath.Base(p) == filepath.Base(corpusManifest) {
			return nil
		}
		b, err := os.ReadFile(p)
		if err != nil {
			return err
		}
		rel, err := filepath.Rel(root, p)
		if err != nil {
			return err
		}
		sum := sha256.Sum256(b)
		out[filepath.ToSlash(rel)] = hex.EncodeToString(sum[:])
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	return out
}

// TestFuzzCorpusManifest pins every committed fuzz corpus file by its sha256:
// a file added, removed or changed (the fuzzer's finds included) fails the
// test and is named. A deliberate change is recorded with
//
//	go test ./relay -run TestFuzzCorpusManifest -update-corpus-manifest
func TestFuzzCorpusManifest(t *testing.T) {
	got := corpusHashes(t)
	if len(got) == 0 {
		t.Fatal("no corpus file found under testdata/fuzz")
	}
	names := make([]string, 0, len(got))
	for n := range got {
		names = append(names, n)
	}
	slices.Sort(names)
	if *updateCorpusManifest {
		var sb strings.Builder
		for _, n := range names {
			sb.WriteString(got[n] + "  " + n + "\n")
		}
		if err := os.WriteFile(corpusManifest, []byte(sb.String()), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	raw, err := os.ReadFile(corpusManifest)
	if err != nil {
		t.Fatalf("%v (run with -update-corpus-manifest)", err)
	}
	want := map[string]string{}
	for i, line := range strings.Split(strings.TrimSuffix(string(raw), "\n"), "\n") {
		sum, name, ok := strings.Cut(line, "  ")
		if !ok || len(sum) != 64 || name == "" {
			t.Fatalf("%s line %d is not \"<sha256>  <path>\": %q", corpusManifest, i+1, line)
		}
		if _, dup := want[name]; dup {
			t.Fatalf("%s lists %s twice", corpusManifest, name)
		}
		want[name] = sum
	}
	for _, n := range names {
		w, ok := want[n]
		switch {
		case !ok:
			t.Errorf("corpus file %s is not in the manifest (run with -update-corpus-manifest)", n)
		case w != got[n]:
			t.Errorf("corpus file %s changed: sha256 %s, manifest %s (run with -update-corpus-manifest)", n, got[n], w)
		}
	}
	for n := range want {
		if _, ok := got[n]; !ok {
			t.Errorf("corpus file %s is in the manifest but missing on disk (run with -update-corpus-manifest)", n)
		}
	}
}
