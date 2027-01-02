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

// A Write that found the stream open and then waited for its turn looks again
// once it has it.
func TestWriteLooksAgainWhenItsTurnComes(t *testing.T) {
	t.Run("closed meanwhile", func(t *testing.T) {
		w := &wire{}
		st := testStream(w)
		st.sending <- struct{}{}
		done := write(st, []byte("data"))
		time.Sleep(10 * time.Millisecond)
		st.mu.Lock()
		st.closedLocal = true
		st.mu.Unlock()
		<-st.sending
		if r := result(t, done); r.n != 0 || !errors.Is(r.err, net.ErrClosed) {
			t.Errorf("Write = %d, %v", r.n, r.err)
		}
		if got := w.frames(); len(got) != 0 {
			t.Errorf("sent %v", got)
		}
	})
	t.Run("credit spent meanwhile", func(t *testing.T) {
		w := &wire{}
		st := testStream(w)
		st.window, st.credit = 4, 4
		st.sending <- struct{}{}
		a, b := write(st, []byte("data")), write(st, []byte("data"))
		time.Sleep(10 * time.Millisecond)
		<-st.sending
		var first written
		var other chan written
		select {
		case first = <-a:
			other = b
		case first = <-b:
			other = a
		case <-time.After(5 * time.Second):
			t.Fatal("no Write returned")
		}
		if first.n != 4 || first.err != nil {
			t.Errorf("first Write = %d, %v", first.n, first.err)
		}
		runtime.Gosched()
		if err := st.Close(); err != nil {
			t.Fatal(err)
		}
		if r := result(t, other); r.n != 0 || !errors.Is(r.err, net.ErrClosed) {
			t.Errorf("second Write = %d, %v", r.n, r.err)
		}
		if got, want := w.frames(), []frame.Type{frame.TypeData, frame.TypeClose}; !slices.Equal(got, want) {
			t.Errorf("sent %v, want %v", got, want)
		}
	})
}
