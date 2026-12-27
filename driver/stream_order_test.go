// SPDX-License-Identifier: BSD-3-Clause

package driver

import (
	"context"
	"errors"
	"io"
	"net"
	"runtime"
	"slices"
	"sync"
	"testing"
	"time"

	"github.com/go-wasmcontainers/relay/frame"
)

// wire is a transport that records the frames written to it. With hold set,
// the first DATA write reports on held and then waits for hold.
type wire struct {
	mu         sync.Mutex
	got        []frame.Type
	held, hold chan struct{}
}

func (w *wire) ReadMessage(ctx context.Context) ([]byte, error) { return nil, io.EOF }
func (w *wire) Close(string) error                              { return nil }

func (w *wire) WriteMessage(_ context.Context, msg []byte) error {
	f, err := frame.Decode(msg)
	if err != nil {
		return err
	}
	w.mu.Lock()
	w.got = append(w.got, f.Type)
	first := len(w.got) == 1
	w.mu.Unlock()
	if w.hold != nil && first && f.Type == frame.TypeData {
		close(w.held)
		<-w.hold
	}
	return nil
}

func (w *wire) frames() []frame.Type {
	w.mu.Lock()
	defer w.mu.Unlock()
	return slices.Clone(w.got)
}

func testStream(w *wire) *stream {
	return newStream(&Session{t: w, ctx: context.Background(), wmu: make(chan struct{}, 1)}, 1)
}

type written struct {
	n   int
	err error
}

func write(st *stream, p []byte) chan written {
	ch := make(chan written, 1)
	go func() {
		n, err := st.Write(p)
		ch <- written{n, err}
	}()
	return ch
}

func result(t *testing.T, ch chan written) written {
	t.Helper()
	select {
	case r := <-ch:
		return r
	case <-time.After(5 * time.Second):
		t.Fatal("Write did not return")
		return written{}
	}
}

func reserved(st *stream) bool {
	st.mu.Lock()
	defer st.mu.Unlock()
	return st.credit < st.window
}

// A chunk Write has accepted, but not yet put on the wire, goes out before
// CLOSE. On one processor, Close runs between the release of the session's
// write lock and the writer that was waiting for it: the schedule that put
// CLOSE first.
func TestAcceptedDataGoesBeforeClose(t *testing.T) {
	defer runtime.GOMAXPROCS(runtime.GOMAXPROCS(1))
	for name, end := range map[string]func(*stream) error{"Close": (*stream).Close, "CloseWrite": (*stream).CloseWrite} {
		t.Run(name, func(t *testing.T) {
			w := &wire{}
			st := testStream(w)
			st.s.wmu <- struct{}{} // another frame is being written
			done := write(st, []byte("data"))
			for !reserved(st) {
				runtime.Gosched()
			}
			<-st.s.wmu
			if err := end(st); err != nil {
				t.Fatal(err)
			}
			if r := result(t, done); r.n != 4 || r.err != nil {
				t.Errorf("Write = %d, %v", r.n, r.err)
			}
			if got, want := w.frames(), []frame.Type{frame.TypeData, frame.TypeClose}; !slices.Equal(got, want) {
				t.Errorf("sent %v, want %v", got, want)
			}
		})
	}
}

// While a chunk is being written, Close waits for that one and no other: Write
// reports it and net.ErrClosed.
func TestCloseDuringAWriteSendsNoFurtherChunk(t *testing.T) {
	for name, end := range map[string]func(*stream) error{"Close": (*stream).Close, "CloseWrite": (*stream).CloseWrite} {
		t.Run(name, func(t *testing.T) {
			w := &wire{held: make(chan struct{}), hold: make(chan struct{})}
			st := testStream(w)
			st.window, st.credit = 4*frame.MaxPayload, 4*frame.MaxPayload
			done := write(st, make([]byte, 3*frame.MaxPayload))
			<-w.held
			ended := make(chan error, 1)
			go func() { ended <- end(st) }()
			for closed := false; !closed; runtime.Gosched() {
				st.mu.Lock()
				closed = st.closedLocal
				st.mu.Unlock()
			}
			close(w.hold)
			if r := result(t, done); r.n != frame.MaxPayload || !errors.Is(r.err, net.ErrClosed) {
				t.Errorf("Write = %d, %v", r.n, r.err)
			}
			if err := <-ended; err != nil {
				t.Fatal(err)
			}
			if got, want := w.frames(), []frame.Type{frame.TypeData, frame.TypeClose}; !slices.Equal(got, want) {
				t.Errorf("sent %v, want %v", got, want)
			}
		})
	}
}

// Neither Close nor CloseWrite waits for a Write that has no credit: they end
// it.
func TestCloseEndsAWriteWaitingForCredit(t *testing.T) {
	for name, end := range map[string]func(*stream) error{"Close": (*stream).Close, "CloseWrite": (*stream).CloseWrite} {
		t.Run(name, func(t *testing.T) {
			w := &wire{}
			st := testStream(w)
			st.window, st.credit = 4, 4
			done := write(st, []byte("12345678"))
			for !slices.Contains(w.frames(), frame.TypeData) {
				runtime.Gosched()
			}
			time.Sleep(10 * time.Millisecond) // let it wait
			if err := end(st); err != nil {
				t.Fatal(err)
			}
			if r := result(t, done); r.n != 4 || !errors.Is(r.err, net.ErrClosed) {
				t.Errorf("Write = %d, %v", r.n, r.err)
			}
			if got, want := w.frames(), []frame.Type{frame.TypeData, frame.TypeClose}; !slices.Equal(got, want) {
				t.Errorf("sent %v, want %v", got, want)
			}
		})
	}
}
