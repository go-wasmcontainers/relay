// SPDX-License-Identifier: BSD-3-Clause

package driver

import (
	"context"
	"errors"
	"os"
	"sync/atomic"
	"time"

	"google.golang.org/protobuf/proto"

	"github.com/go-wasmcontainers/relay/frame"
	v1 "github.com/go-wasmcontainers/relay/gen/relayv1"
	"github.com/go-wasmcontainers/relay/internal/scrub"
)

// Messages are written one at a time, and a write to a peer that stops
// reading lasts until the transport gives up. A turn to write is therefore a
// channel holding one value, so that waiting for it can end: with the
// session, with a context, or with a deadline.

// closeGrace is how long a Close waits for its message to be written. Past
// that it returns, and the message goes out in its turn if the session lasts.
var closeGrace = 250 * time.Millisecond

var errCanceled = errors.New("canceled")

// take takes the session's turn to write, unless the session ends or cancel
// closes first. A turn that is free is taken in either case.
func (s *Session) take(cancel <-chan struct{}) error {
	select {
	case s.wmu <- struct{}{}:
		return nil
	default:
	}
	select {
	case s.wmu <- struct{}{}:
		return nil
	case <-s.done:
		return s.Err()
	case <-cancel:
		return errCanceled
	}
}

// put writes b and gives up the turn, which the caller has taken.
func (s *Session) put(b []byte) error {
	defer func() { <-s.wmu }()
	if err := s.Err(); err != nil {
		return err
	}
	// A write on a closed WebSocket reports the server's close reason.
	return scrub.Error(s.t.WriteMessage(s.ctx, b), s.sentSecrets()...)
}

// writeContext writes a message, waiting no longer than ctx allows. A write
// that has started is left to finish: abandoned says that one was, so the
// message may reach the relay although ctx ended.
func (s *Session) writeContext(ctx context.Context, t frame.Type, id uint32, m proto.Message) (abandoned bool, err error) {
	p, err := proto.Marshal(m)
	if err != nil {
		return false, err
	}
	b, err := frame.Encode(frame.Frame{Type: t, Stream: id, Payload: p})
	if err != nil {
		return false, err
	}
	if err := s.take(ctx.Done()); err != nil {
		if err == errCanceled {
			err = ctx.Err()
		}
		return false, err
	}
	if ctx.Done() == nil {
		return false, s.put(b)
	}
	written := make(chan error, 1)
	go func() { written <- s.put(b) }()
	select {
	case err := <-written:
		return false, err
	case <-ctx.Done():
		return true, ctx.Err()
	}
}

// connect writes the CONNECT of stream id, waiting no longer than ctx allows.
// One left to finish is taken back by a RESET, which follows it.
func (s *Session) connect(ctx context.Context, id uint32, c *v1.Connect) error {
	abandoned, err := s.writeContext(ctx, frame.TypeConnect, id, c)
	if abandoned {
		s.reset(id)
	}
	return err
}

// reset gives stream id up, without waiting for the RESET to be written.
func (s *Session) reset(id uint32) {
	go s.write(frame.TypeReset, id, nil)
}

// soon runs send and returns its error, or nil once closeGrace has passed,
// leaving send to finish.
func soon(send func() error) error {
	sent := make(chan error, 1)
	go func() { sent <- send() }()
	t := time.NewTimer(closeGrace)
	defer t.Stop()
	select {
	case err := <-sent:
		return err
	case <-t.C:
		return nil
	}
}

// farewell sends a message that gives something up (a port, an address),
// waiting no longer than closeGrace. While one is still to be written, pending
// keeps further calls from adding another behind it.
func (s *Session) farewell(pending *atomic.Bool, t frame.Type, m proto.Message) error {
	if !pending.CompareAndSwap(false, true) {
		return nil
	}
	return soon(func() error {
		defer pending.Store(false)
		return s.writeMsg(t, 0, m)
	})
}

// turn takes t for a write on the stream. It gives up when the stream's state
// changes (took is then false: look again), when the write deadline passes, or
// when the session ends. st.mu held on entry and exit.
func (st *stream) turn(t chan struct{}) (took bool, err error) {
	select {
	case t <- struct{}{}:
		return true, nil
	default:
	}
	changed, deadline := st.notify, st.wdl
	st.mu.Unlock()
	defer st.mu.Lock()
	var expired <-chan time.Time
	if !deadline.IsZero() {
		d := time.Until(deadline)
		if d <= 0 {
			return false, os.ErrDeadlineExceeded
		}
		timer := time.NewTimer(d)
		defer timer.Stop()
		expired = timer.C
	}
	select {
	case t <- struct{}{}:
		return true, nil
	case <-changed:
		return false, nil
	case <-expired:
		return false, os.ErrDeadlineExceeded
	case <-st.s.done:
		return false, st.s.Err()
	}
}
