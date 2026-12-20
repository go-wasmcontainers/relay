// SPDX-License-Identifier: BSD-3-Clause

package relay

import "testing"

func TestIsSessionID(t *testing.T) {
	for who, want := range map[string]bool{
		"s-1": true, "s-42": true, "s-007": true,
		"": false, "s-": false, "s": false, "s-x": false, "s-1x": false, "s-1-2": false,
		"S-1": false, "x-1": false, "s--1": false, "ss-1": false, "s-teacher": false, "sg-1": false,
	} {
		if got := isSessionID(who); got != want {
			t.Errorf("isSessionID(%q) = %v, want %v", who, got, want)
		}
	}
}

// What newID(sessionPrefix) hands out is always session-id shaped.
func TestNewSessionIDsAreSessionIDShaped(t *testing.T) {
	sc := &sClass{}
	for i := 0; i < 3; i++ {
		if id := sc.newID(sessionPrefix); !isSessionID(id) {
			t.Errorf("newID(sessionPrefix) = %q is not session-id shaped", id)
		}
	}
}
