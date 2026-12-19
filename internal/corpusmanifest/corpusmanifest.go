// SPDX-License-Identifier: BSD-3-Clause

// Package corpusmanifest pins a committed fuzz corpus by the sha256 of every
// file, so that a seed added, removed or changed fails a test. It is shared by
// the relay and egress packages, which each keep their corpus under
// testdata/fuzz.
//
// The manifest detects unrecorded changes, not deliberate ones: whoever edits a
// seed can rerun the update flag, so review of the manifest diff is the control.
package corpusmanifest

import (
	"crypto/sha256"
	"encoding/hex"
	"flag"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
)

var update = flag.Bool("update-corpus-manifest", false, "rewrite testdata/fuzz/MANIFEST.sha256")

// Name is the manifest's file name, kept inside the corpus root.
const Name = "MANIFEST.sha256"

// Hashes is the sha256 of every file under root (the manifest itself
// excepted), keyed by its slash path relative to root.
func Hashes(root string) (map[string]string, error) {
	out := map[string]string{}
	fsys := os.DirFS(root) // slash paths relative to root, no Rel needed
	err := fs.WalkDir(fsys, ".", func(p string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if d.IsDir() {
			return nil
		}
		// Only a regular file is opened: a symlink can point outside the corpus
		// and a FIFO blocks the read. The root manifest is held to it too, since
		// Verify reads it.
		if !d.Type().IsRegular() {
			return fmt.Errorf("%s is not a regular file (%s)", p, d.Type())
		}
		if p == Name { // only the root manifest is the manifest
			return nil
		}
		b, err := fs.ReadFile(fsys, p)
		if err != nil {
			return err
		}
		sum := sha256.Sum256(b)
		out[p] = hex.EncodeToString(sum[:])
		return nil
	})
	return out, err
}

// Format renders hashes as the manifest's lines, "<sha256>  <path>", sorted.
func Format(hashes map[string]string) string {
	names := make([]string, 0, len(hashes))
	for n := range hashes {
		names = append(names, n)
	}
	slices.Sort(names)
	var sb strings.Builder
	for _, n := range names {
		sb.WriteString(hashes[n] + "  " + n + "\n")
	}
	return sb.String()
}

// Verify compares the corpus under root with the manifest root/MANIFEST.sha256
// and returns one problem per file added, changed or missing. An error means
// the manifest or the corpus could not be read or parsed.
func Verify(root string) (problems []string, err error) {
	got, err := Hashes(root)
	if err != nil {
		return nil, err
	}
	if len(got) == 0 {
		return nil, fmt.Errorf("no corpus file found under %s", root)
	}
	mpath := filepath.Join(root, Name)
	raw, err := os.ReadFile(mpath)
	if err != nil {
		return nil, fmt.Errorf("%v (run with -update-corpus-manifest)", err)
	}
	want := map[string]string{}
	for i, line := range strings.Split(strings.TrimSuffix(string(raw), "\n"), "\n") {
		sum, name, ok := strings.Cut(line, "  ")
		if !ok || len(sum) != 64 || name == "" {
			return nil, fmt.Errorf("%s line %d is not \"<sha256>  <path>\": %q", mpath, i+1, line)
		}
		if _, dup := want[name]; dup {
			return nil, fmt.Errorf("%s lists %s twice", mpath, name)
		}
		want[name] = sum
	}
	names := make([]string, 0, len(got))
	for n := range got {
		names = append(names, n)
	}
	slices.Sort(names)
	for _, n := range names {
		w, ok := want[n]
		switch {
		case !ok:
			problems = append(problems, fmt.Sprintf("corpus file %s is not in the manifest (run with -update-corpus-manifest)", n))
		case w != got[n]:
			problems = append(problems, fmt.Sprintf("corpus file %s changed: sha256 %s, manifest %s (run with -update-corpus-manifest)", n, got[n], w))
		}
	}
	wnames := make([]string, 0, len(want))
	for n := range want {
		wnames = append(wnames, n)
	}
	slices.Sort(wnames)
	for _, n := range wnames {
		if _, ok := got[n]; !ok {
			problems = append(problems, fmt.Sprintf("corpus file %s is in the manifest but missing on disk (run with -update-corpus-manifest)", n))
		}
	}
	return problems, nil
}

// Check is the body of a package's TestFuzzCorpusManifest: it pins the corpus
// under root, and with -update-corpus-manifest first rewrites the manifest.
//
// The manifest detects unrecorded changes, not deliberate tampering: whoever
// edits a seed can rerun the update flag, so review of the manifest diff is
// the control.
func Check(t *testing.T, root string) {
	t.Helper()
	if *update {
		got, err := Hashes(root)
		if err != nil {
			t.Fatal(err)
		}
		if len(got) == 0 {
			t.Fatalf("no corpus file found under %s", root)
		}
		if err := os.WriteFile(filepath.Join(root, Name), []byte(Format(got)), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	problems, err := Verify(root)
	if err != nil {
		t.Fatal(err)
	}
	for _, p := range problems {
		t.Error(p)
	}
}
