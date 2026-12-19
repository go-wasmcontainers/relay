// SPDX-License-Identifier: BSD-3-Clause

package relay

import "testing"

func TestLooksLikeSessionID(t *testing.T) {
	for label, want := range map[string]bool{
		"s-1": true, "s-42": true, "s-007": true,
		"": false, "s-": false, "s": false, "s-x": false, "s-1x": false, "s-1-2": false,
		"S-1": false, "x-1": false, "s--1": false, "ss-1": false, "s-teacher": false,
	} {
		if got := looksLikeSessionID(label); got != want {
			t.Errorf("looksLikeSessionID(%q) = %v, want %v", label, got, want)
		}
	}
}
