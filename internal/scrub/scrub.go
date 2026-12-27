// SPDX-License-Identifier: BSD-3-Clause

// Package scrub makes text that a peer had a hand in safe to return or print:
// a server can echo back what it was sent, in an error message, a header or a
// close reason.
package scrub

import (
	"errors"
	"strings"
	"unicode"
	"unicode/utf8"
)

// Max is the most of a text that is kept, in bytes.
const Max = 1024

// String removes control and other non-printing characters from s, then
// replaces each of the secrets, then cuts it to Max bytes. The order matters:
// a secret split by such characters is whole again before it is looked for,
// and a cut cannot leave part of one behind.
func String(s string, secrets ...string) string {
	s = strings.Map(func(r rune) rune {
		switch {
		case r == '\n' || r == '\t':
			return ' '
		case r == utf8.RuneError || !unicode.IsPrint(r):
			return -1
		}
		return r
	}, s)
	for _, k := range secrets {
		if k != "" {
			s = strings.ReplaceAll(s, k, "[redacted]")
		}
	}
	if len(s) > Max {
		s = strings.ToValidUTF8(s[:Max], "") + "..."
	}
	return s
}

// Error is err with its message passed through String. When that changes the
// message, the result still answers errors.Is as err does, but does not unwrap
// to it: the chain holds the text that was removed.
func Error(err error, secrets ...string) error {
	if err == nil {
		return nil
	}
	msg := String(err.Error(), secrets...)
	if msg == err.Error() {
		return err
	}
	return &scrubbed{msg: msg, err: err}
}

type scrubbed struct {
	msg string
	err error
}

func (e *scrubbed) Error() string        { return e.msg }
func (e *scrubbed) Is(target error) bool { return errors.Is(e.err, target) }
