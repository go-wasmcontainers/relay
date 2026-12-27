// SPDX-License-Identifier: BSD-3-Clause

package driver

import (
	"errors"
	"net"
	"net/netip"
	"runtime"
	"testing"
	"time"

	"github.com/go-wasmcontainers/relay/frame"
	v1 "github.com/go-wasmcontainers/relay/gen/relayv1"
)

func closed(st *stream) bool {
	st.mu.Lock()
	defer st.mu.Unlock()
	return st.closed
}

func timer(st *stream) *time.Timer {
	st.mu.Lock()
	defer st.mu.Unlock()
	return st.linger
}

// endSession fails st's session, as the loss of the relay does.
func endSession(st *stream) {
	st.s.done = make(chan struct{})
	st.s.streams = map[uint32]*stream{st.id: st}
	st.s.cancel = func() {}
	st.s.fail(errors.New("the session ended"))
}

// Data left unread resets at Close, without waiting for lingerTimeout.
func TestUnreadDataResetsAtOnce(t *testing.T) {
	setLinger(t, time.Hour)
	w := &wire{}
	st := testStream(w)
	st.onFrame(frame.Frame{Type: frame.TypeData, Payload: []byte("unread")})
	_ = st.Close()
	sent(t, w, frame.TypeClose, frame.TypeReset)
}

// Read after Close fails: what was not read is gone.
func TestReadAfterCloseReturnsNothing(t *testing.T) {
	for name, outside := range map[string]bool{"class network": false, "outside": true} {
		t.Run(name, func(t *testing.T) {
			st := testStream(&wire{})
			st.outside = outside
			st.onFrame(frame.Frame{Type: frame.TypeData, Payload: []byte("unread")})
			_ = st.Close()
			if n, err := st.Read(make([]byte, 16)); n != 0 || !errors.Is(err, net.ErrClosed) {
				t.Errorf("Read = %d, %v", n, err)
			}
		})
	}
}

// While CLOSE waits behind the chunk being sent, nothing resets the stream.
func TestNoResetBeforeClose(t *testing.T) {
	w := &wire{}
	st := testStream(w)
	st.sending.Lock() // a chunk is being written
	done := make(chan error, 1)
	go func() { done <- st.Close() }()
	for !closed(st) {
		runtime.Gosched()
	}
	st.onFrame(frame.Frame{Type: frame.TypeData, Payload: []byte("late")})
	sent(t, w)
	st.sending.Unlock()
	<-done
	sent(t, w, frame.TypeClose, frame.TypeReset)
}

// A stream the peer has finished with holds no timer.
func TestFinishedStreamArmsNoTimer(t *testing.T) {
	for name, typ := range map[string]frame.Type{"peer closed": frame.TypeClose, "peer reset": frame.TypeReset} {
		t.Run(name, func(t *testing.T) {
			setLinger(t, 10*time.Millisecond)
			w := &wire{}
			st := testStream(w)
			st.onFrame(frame.Frame{Type: typ})
			_ = st.Close()
			if timer(st) != nil {
				t.Error("a timer was armed")
			}
			sent(t, w, frame.TypeClose)
		})
	}
}

// The timer is stopped, not left to fire, when the peer ends or the session
// does; a stream closed afterwards starts none.
func TestTimerDoesNotOutliveItsCause(t *testing.T) {
	setLinger(t, time.Hour)
	for name, end := range map[string]func(*stream){
		"peer closed":   func(st *stream) { st.onFrame(frame.Frame{Type: frame.TypeClose}) },
		"session ended": endSession,
	} {
		t.Run(name, func(t *testing.T) {
			st := testStream(&wire{})
			_ = st.Close()
			tm := timer(st)
			if tm == nil {
				t.Fatal("no timer")
			}
			end(st)
			if tm.Stop() {
				t.Error("the timer was still pending")
			}
		})
	}
	t.Run("closed after the session ended", func(t *testing.T) {
		st := testStream(&wire{})
		endSession(st)
		_ = st.Close()
		if timer(st) != nil {
			t.Error("a timer was armed")
		}
	})
}

// The RESET releases the stream here, without waiting for the relay's answer.
func TestAbandonForgets(t *testing.T) {
	st := testStream(&wire{})
	st.s.streams = map[uint32]*stream{st.id: st}
	st.abandon()
	st.s.mu.Lock()
	defer st.s.mu.Unlock()
	if len(st.s.streams) != 0 {
		t.Error("still held")
	}
}

// A connection to the outside is never reset, whatever it says and however
// long it takes.
func TestOutsideStreamIsNotReset(t *testing.T) {
	setLinger(t, 10*time.Millisecond)
	w := &wire{}
	st := testStream(w)
	st.outside = true
	st.onFrame(frame.Frame{Type: frame.TypeData, Payload: []byte("unread")})
	_ = st.Close()
	st.onFrame(frame.Frame{Type: frame.TypeData, Payload: []byte("late")})
	if timer(st) != nil {
		t.Error("a timer was armed")
	}
	sent(t, w, frame.TypeClose)
}

func TestOutsideTheClassNetwork(t *testing.T) {
	s := &Session{welcome: &v1.Welcome{Network: &v1.Network{Cidr: "10.42.0.0/16"}}}
	for a, want := range map[string]bool{"10.42.3.4": false, "93.184.216.34": true, "10.43.0.1": true} {
		if got := s.outside(netip.MustParseAddr(a)); got != want {
			t.Errorf("%s: %v", a, got)
		}
	}
	if (&Session{welcome: &v1.Welcome{}}).outside(netip.MustParseAddr("93.184.216.34")) {
		t.Error("outside with no network announced")
	}
}
