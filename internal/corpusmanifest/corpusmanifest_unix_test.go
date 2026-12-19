// SPDX-License-Identifier: BSD-3-Clause

//go:build unix

package corpusmanifest

import (
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
	"time"
)

// A regular file the test cannot read is an error, not an empty seed.
func TestHashesFailsOnUnreadableRegularFile(t *testing.T) {
	root := recorded(t)
	p := filepath.Join(root, "FuzzA", "seed1")
	if err := os.Chmod(p, 0); err != nil {
		t.Fatal(err)
	}
	if f, err := os.Open(p); err == nil {
		f.Close()
		t.Skip("the file is still readable (running as root?)")
	}
	if _, err := Hashes(root); err == nil {
		t.Fatal("an unreadable file was hashed as empty")
	}
}

// A FIFO in the corpus is refused without being opened: opening it would block
// the test for ever.
func TestFIFOIsRefusedNotOpened(t *testing.T) {
	root := recorded(t)
	if err := syscall.Mkfifo(filepath.Join(root, "FuzzA", "pipe"), 0o600); err != nil {
		t.Skip("mkfifo unavailable:", err)
	}
	done := make(chan error, 1)
	go func() { _, err := Verify(root); done <- err }()
	select {
	case err := <-done:
		if err == nil || !strings.Contains(err.Error(), "not a regular file") {
			t.Fatalf("error %v, want \"not a regular file\"", err)
		}
	case <-time.After(10 * time.Second):
		t.Fatal("Verify blocked on a FIFO")
	}
}
