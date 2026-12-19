// SPDX-License-Identifier: BSD-3-Clause

package egress

import (
	"path/filepath"
	"testing"

	"github.com/go-wasmcontainers/relay/internal/corpusmanifest"
)

// TestFuzzCorpusManifest pins every committed fuzz corpus file by its sha256,
// as the relay package does for its own corpus: a file added, removed or
// changed fails the test and is named. A deliberate change is recorded with
//
//	go test ./egress -run TestFuzzCorpusManifest -update-corpus-manifest
//
// The manifest detects unrecorded changes, not deliberate tampering: review of
// the manifest diff is the control.
func TestFuzzCorpusManifest(t *testing.T) {
	corpusmanifest.Check(t, filepath.Join("testdata", "fuzz"))
}
