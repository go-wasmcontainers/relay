// SPDX-License-Identifier: BSD-3-Clause

package scrub

import (
	"context"
	"errors"
	"fmt"
	"io"
	"strings"
	"testing"
	"unicode/utf8"
)

func TestString(t *testing.T) {
	for _, c := range []struct{ in, want string }{
		{"plain", "plain"},
		{"a\r\nb\tc\x1b[2J\u202e\x00d\xff", "a b c[2Jd"},
		{"see tok-en here", "see tok-en here"},
		{"see token and token", "see [redacted] and [redacted]"},
		{"see to\x00k\u200ben", "see [redacted]"},
		{strings.Repeat("x", Max), strings.Repeat("x", Max)},
		{strings.Repeat("x", Max+1), strings.Repeat("x", Max) + "..."},
		// The cut falls inside the two bytes of the last é.
		{"x" + strings.Repeat("é", Max), "x" + strings.Repeat("é", (Max-1)/2) + "..."},
		// A secret across the cut is replaced first, not left in part.
		{strings.Repeat("x", Max-3) + "token", strings.Repeat("x", Max-3) + "[re..."},
	} {
		got := String(c.in, "", "token")
		if got != c.want || !utf8.ValidString(got) {
			t.Errorf("String(%.40q) = %.60q (%d bytes), want %.60q", c.in, got, len(got), c.want)
		}
	}
}

// Every return path of a dial goes through Error, success included.
func TestErrorOfNil(t *testing.T) {
	defer func() {
		if r := recover(); r != nil {
			t.Errorf("Error(nil) panicked: %v", r)
		}
	}()
	if err := Error(nil, "token"); err != nil {
		t.Errorf("Error(nil) = %v", err)
	}
}

func TestError(t *testing.T) {
	same := fmt.Errorf("nothing to hide: %w", io.EOF)
	if Error(same, "token") != same {
		t.Error("an error with nothing to remove was replaced")
	}
	err := Error(fmt.Errorf("got token: %w", context.DeadlineExceeded), "token")
	if err.Error() != "got [redacted]: context deadline exceeded" {
		t.Errorf("message %q", err)
	}
	if !errors.Is(err, context.DeadlineExceeded) || errors.Is(err, io.EOF) {
		t.Error("errors.Is changed")
	}
	if errors.Unwrap(err) != nil {
		t.Error("the unscrubbed error is reachable")
	}
}
