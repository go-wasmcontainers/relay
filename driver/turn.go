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

// flushGrace is how long Session.Close waits for the messages that other Closes
// left to be written. A peer that reads slowly gets them; one that stopped
// reading holds the session's end up no longer than this.
var flushGrace = time.Second

// flush waits until no message of soon is left to write, the session has ended,
// or flushGrace has passed.
func (s *Session) flush() {
	s.mu.Lock()
	if s.leaving == 0 {
		s.mu.Unlock()
		return
	}
	if s.left == nil {
		s.left = make(chan struct{})
	}
	left := s.left
	s.mu.Unlock()
	t := time.NewTimer(flushGrace)
	defer t.Stop()
	select {
	case <-left:
	case <-s.done:
	case <-t.C:
	}
}

// soon runs send and returns its error, or nil once closeGrace has passed,
// leaving send to finish.
func (s *Session) soon(send func() error) error {
	s.mu.Lock()
	s.leaving++
	s.mu.Unlock()
	sent := make(chan error, 1)
	go func() {
		err := send()
		s.mu.Lock()
		s.leaving--
		if s.leaving == 0 && s.left != nil {
			close(s.left)
			s.left = nil
		}
		s.mu.Unlock()
		sent <- err
	}()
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
	return s.soon(func() error {
		defer pending.Store(false)
		return s.writeMsg(t, 0, m)
	})
}

// turn takes t for a write on the stream. It gives up when the write deadline
// passes, when the session ends and, while the stream's own turn is waited for,
// when the stream ends (took is then false: look again). No other change of the
// stream ends the wait, so none costs it its place among those waiting. st.mu
// held on entry and exit.
func (st *stream) turn(t chan struct{}) (took bool, err error) {
	select {
	case t <- struct{}{}:
		return true, nil
	default:
	}
	deadline := st.wdl
	if !deadline.IsZero() {
		d := time.Until(deadline)
		if d <= 0 {
			return false, os.ErrDeadlineExceeded
		}
	}
	// A chunk that has the stream's turn is sent even if Close comes now.
	var ended <-chan struct{}
	if t == st.sending {
		if st.ended == nil {
			st.ended = make(chan struct{})
		}
		ended = st.ended
	}
	st.waiting++
	st.arm()
	expired := st.expired
	defer func() {
		st.waiting--
		if st.waiting == 0 {
			st.disarm()
		}
	}()
	st.mu.Unlock()
	defer st.mu.Lock()
	select {
	case t <- struct{}{}:
		return true, nil
	case <-ended:
		return false, nil
	case <-expired:
		return false, os.ErrDeadlineExceeded
	case <-st.s.done:
		return false, st.s.Err()
	}
}

// arm has expired close at the write deadline, for those waiting in turn. A
// channel that has not closed is kept: a new deadline does not cost them their
// place. st.mu held.
func (st *stream) arm() {
	st.disarm()
	if st.expired == nil || fired(st.expired) {
		st.expired = make(chan struct{})
	}
	if st.waiting == 0 || st.wdl.IsZero() {
		return
	}
	ch := st.expired
	st.wtimer = time.AfterFunc(time.Until(st.wdl), func() { close(ch) })
}

// disarm stops the deadline's timer. One that has fired is let finish, so that
// expired is seen to be closed. st.mu held.
func (st *stream) disarm() {
	if st.wtimer != nil && !st.wtimer.Stop() {
		<-st.expired
	}
	st.wtimer = nil
}

// fired reports whether ch, which is never sent on, is closed.
func fired(ch <-chan struct{}) bool {
	select {
	case <-ch:
		return true
	default:
		return false
	}
}
