// SPDX-License-Identifier: BSD-3-Clause

package corpusmanifest

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func write(t *testing.T, root, rel, body string) {
	t.Helper()
	p := filepath.Join(root, filepath.FromSlash(rel))
	if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(p, []byte(body), 0o644); err != nil {
		t.Fatal(err)
	}
}

// recorded builds a two-seed corpus with its manifest.
func recorded(t *testing.T) string {
	t.Helper()
	root := t.TempDir()
	write(t, root, "FuzzA/seed1", "go test fuzz v1\n[]byte(\"a\")\n")
	write(t, root, "FuzzB/seed2", "go test fuzz v1\n[]byte(\"b\")\n")
	h, err := Hashes(root)
	if err != nil {
		t.Fatal(err)
	}
	write(t, root, Name, Format(h))
	return root
}

func TestVerifyDetectsEveryChange(t *testing.T) {
	if p, err := Verify(recorded(t)); err != nil || len(p) != 0 {
		t.Fatalf("an untouched corpus: problems %v, err %v", p, err)
	}
	for _, c := range []struct {
		name   string
		mutate func(t *testing.T, root string)
		want   string
	}{
		{"edit", func(t *testing.T, r string) { write(t, r, "FuzzA/seed1", "go test fuzz v1\n[]byte(\"x\")\n") }, "FuzzA/seed1 changed"},
		{"delete", func(t *testing.T, r string) {
			if err := os.Remove(filepath.Join(r, "FuzzB", "seed2")); err != nil {
				t.Fatal(err)
			}
		}, "FuzzB/seed2 is in the manifest but missing"},
		{"add", func(t *testing.T, r string) { write(t, r, "FuzzA/seed3", "new") }, "FuzzA/seed3 is not in the manifest"},
	} {
		t.Run(c.name, func(t *testing.T) {
			root := recorded(t)
			c.mutate(t, root)
			p, err := Verify(root)
			if err != nil {
				t.Fatal(err)
			}
			if len(p) != 1 || !strings.Contains(p[0], c.want) {
				t.Fatalf("problems %q, want one containing %q", p, c.want)
			}
		})
	}
}

func TestVerifyRefusesBadInput(t *testing.T) {
	wantErr := func(t *testing.T, root, want string) {
		t.Helper()
		_, err := Verify(root)
		if err == nil || !strings.Contains(err.Error(), want) {
			t.Fatalf("Verify error %v, want one containing %q", err, want)
		}
	}
	root := recorded(t)
	write(t, root, Name, "not-a-manifest\n")
	wantErr(t, root, "line 1 is not")
	h, _ := Hashes(root)
	line := strings.TrimSuffix(Format(h), "\n")
	first, _, _ := strings.Cut(line, "\n")
	write(t, root, Name, line+"\n"+first+"\n")
	wantErr(t, root, "twice")
	if err := os.Remove(filepath.Join(root, Name)); err != nil {
		t.Fatal(err)
	}
	wantErr(t, root, "-update-corpus-manifest")
	// An empty corpus is refused as such, even when a manifest is present.
	empty := t.TempDir()
	write(t, empty, Name, "")
	wantErr(t, empty, "no corpus file found")
	// A corpus root that does not exist is a walk error, not an empty corpus.
	_, err := Verify(filepath.Join(t.TempDir(), "absent"))
	if err == nil || strings.Contains(err.Error(), "no corpus file") {
		t.Fatalf("a missing root: error %v", err)
	}
}

// Only the root MANIFEST.sha256 is the manifest: one nested in a directory is
// a corpus file like any other, so adding it is reported.
func TestNestedManifestIsACorpusFile(t *testing.T) {
	root := recorded(t)
	write(t, root, "FuzzA/"+Name, "anything")
	p, err := Verify(root)
	if err != nil {
		t.Fatal(err)
	}
	if len(p) != 1 || !strings.Contains(p[0], "FuzzA/"+Name+" is not in the manifest") {
		t.Fatalf("problems %q, want the nested manifest reported as added", p)
	}
}

// A symlink is refused before it is opened, even one to a plain file inside the
// corpus, and so is a symlink standing in for the root manifest.
func TestSymlinkIsRefused(t *testing.T) {
	for _, link := range []string{"FuzzA/alias", Name} {
		root := recorded(t)
		if link == Name {
			if err := os.Remove(filepath.Join(root, Name)); err != nil {
				t.Fatal(err)
			}
		}
		if err := os.Symlink(filepath.Join(root, "FuzzA", "seed1"), filepath.Join(root, filepath.FromSlash(link))); err != nil {
			t.Skip("symlinks unavailable:", err)
		}
		_, err := Verify(root)
		if err == nil || !strings.Contains(err.Error(), "not a regular file") {
			t.Fatalf("symlink %s: error %v, want \"not a regular file\"", link, err)
		}
	}
}

func TestHashesFailsOnUnreadableFile(t *testing.T) {
	root := t.TempDir()
	if err := os.Symlink(filepath.Join(root, "nowhere"), filepath.Join(root, "dangling")); err != nil {
		t.Skip("symlinks unavailable:", err)
	}
	if _, err := Hashes(root); err == nil {
		t.Fatal("a file that cannot be read was hashed")
	}
}
