// SPDX-License-Identifier: BSD-3-Clause

package relay

import (
	"path/filepath"
	"testing"

	"github.com/go-wasmcontainers/relay/internal/corpusmanifest"
)

// TestFuzzCorpusManifest pins every committed fuzz corpus file by its sha256:
// a file added, removed or changed (the fuzzer's finds included) fails the
// test and is named. A deliberate change is recorded with
//
//	go test ./relay -run TestFuzzCorpusManifest -update-corpus-manifest
//
// The manifest detects unrecorded changes, not deliberate tampering (whoever
// edits a seed can rerun the update flag): review of the manifest diff is the
// control. The check is shared with the egress package.
func TestFuzzCorpusManifest(t *testing.T) {
	corpusmanifest.Check(t, filepath.Join("testdata", "fuzz"))
}
