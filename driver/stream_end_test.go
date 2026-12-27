// SPDX-License-Identifier: BSD-3-Clause

package driver

import (
	"errors"
	"net"
	"runtime"
	"slices"
	"testing"
	"time"

	"github.com/go-wasmcontainers/relay/frame"
)

func setLinger(t *testing.T, d time.Duration) {
	was := lingerTimeout
	lingerTimeout = d
	t.Cleanup(func() { lingerTimeout = was })
}

func sent(t *testing.T, w *wire, want ...frame.Type) {
	t.Helper()
	for until := time.Now().Add(5 * time.Second); len(w.frames()) < len(want) && time.Now().Before(until); {
		time.Sleep(time.Millisecond)
	}
	time.Sleep(50 * time.Millisecond) // and nothing more
	if got := w.frames(); !slices.Equal(got, want) {
		t.Errorf("sent %v, want %v", got, want)
	}
}

// A peer that neither writes nor ends its side is reset after lingerTimeout,
// once, and CLOSE is sent once however the stream was closed.
func TestSilentPeerIsResetAfterLinger(t *testing.T) {
	setLinger(t, 10*time.Millisecond)
	for name, halfFirst := range map[string]bool{"Close": false, "CloseWrite then Close": true} {
		t.Run(name, func(t *testing.T) {
			w := &wire{}
			st := testStream(w)
			if halfFirst {
				_ = st.CloseWrite()
			}
			_ = st.Close()
			_ = st.Close()
			sent(t, w, frame.TypeClose, frame.TypeReset)
		})
	}
}

// Nothing bounds a half-closed stream, and a peer that ends its side is not
// reset.
func TestNoResetWithoutCause(t *testing.T) {
	setLinger(t, 10*time.Millisecond)
	for name, run := range map[string]func(*stream){
		"CloseWrite only": func(st *stream) { _ = st.CloseWrite() },
		"peer ended first": func(st *stream) {
			st.onFrame(frame.Frame{Type: frame.TypeClose})
			_ = st.Close()
		},
		"peer ends during linger": func(st *stream) {
			lingerTimeout = time.Second
			_ = st.Close()
			st.onFrame(frame.Frame{Type: frame.TypeClose})
		},
	} {
		t.Run(name, func(t *testing.T) {
			w := &wire{}
			run(testStream(w))
			sent(t, w, frame.TypeClose)
		})
	}
}

// Data that arrives while CLOSE waits to be written resets the stream after
// CLOSE, not before.
func TestResetFollowsClose(t *testing.T) {
	w := &wire{}
	st := testStream(w)
	st.s.wmu <- struct{}{} // another frame is being written
	done := make(chan error, 1)
	go func() { done <- st.Close() }()
	for closed := false; !closed; runtime.Gosched() {
		st.mu.Lock()
		closed = st.closed
		st.mu.Unlock()
	}
	st.onFrame(frame.Frame{Type: frame.TypeData, Payload: []byte("late")})
	<-st.s.wmu
	if err := <-done; err != nil {
		t.Fatal(err)
	}
	sent(t, w, frame.TypeClose, frame.TypeReset)
}

// Read after Close fails with net.ErrClosed, also once the peer has ended.
func TestReadAfterCloseIsClosed(t *testing.T) {
	st := testStream(&wire{})
	st.onFrame(frame.Frame{Type: frame.TypeClose})
	_ = st.Close()
	if _, err := st.Read(make([]byte, 1)); !errors.Is(err, net.ErrClosed) {
		t.Errorf("Read: %v", err)
	}
}

// A linger timer that fires as the peer ends, or a second time, adds no RESET.
func TestLateLingerSendsNothing(t *testing.T) {
	for name, c := range map[string]struct {
		before func(*stream)
		want   []frame.Type
	}{
		"peer ended": {func(st *stream) { st.onFrame(frame.Frame{Type: frame.TypeClose}) }, []frame.Type{frame.TypeClose}},
		"reset sent": {(*stream).abandon, []frame.Type{frame.TypeClose, frame.TypeReset}},
	} {
		t.Run(name, func(t *testing.T) {
			w := &wire{}
			st := testStream(w)
			_ = st.Close()
			c.before(st)
			st.abandon()
			sent(t, w, c.want...)
		})
	}
}
