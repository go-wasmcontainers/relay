// SPDX-License-Identifier: BSD-3-Clause

package driver

import (
	"context"
	"testing"
	"time"
)

// The two waits of this file's tests can only be wrong by never ending. These
// tests sort first, so that such a mistake is reported by name instead of as a
// timeout of the whole suite.

func TestAWaitForAMessageThatIsNotWrittenEnds(t *testing.T) {
	stallAfter(t, 20*time.Millisecond)
	_, s, _ := newFar(t)
	within(t, "await", func() error {
		if s.await(make(chan struct{}), nil) {
			t.Error("await reports a message as written")
		}
		return nil
	})
}

func TestARequestWithNoRemovalPendingDoesNotWait(t *testing.T) {
	_, s, _ := newFar(t)
	if err := within(t, "behind", func() error { return s.behind(context.Background(), "nobody") }); err != nil {
		t.Errorf("behind = %v", err)
	}
}
