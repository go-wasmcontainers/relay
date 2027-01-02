// SPDX-License-Identifier: BSD-3-Clause

package driver

import (
	"context"
	"errors"
	"os"
	"runtime"
	"sync"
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

// stallGrace tells a stalled link from a slow one. A Close waits for its
// message to be written for as long as messages are being written; once none
// has been for stallGrace (and at most twice that), it gives the wait up. The
// message stays in the queue. A message holds at most frame.MaxPayload, 16 KiB:
// a link carrying 8 KiB a second or more is never taken for a stalled one.
var stallGrace = 2 * time.Second

// onWait is called as each wait for a queued message starts. A test uses it to
// count the waits, and to have a write complete between two of them.
var onWait = func() {}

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
	err := s.t.WriteMessage(s.ctx, b)
	s.written.Add(1)
	return scrub.Error(err, s.sentSecrets()...)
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

// await waits for done, which is closed once a queued message is written. It
// gives up, returning false, when gone closes or the link stalls (see
// stallGrace). What it learns of a stall serves the next waiter: until a write
// completes, there is nothing to wait for.
func (s *Session) await(done, gone <-chan struct{}) bool {
	onWait()
	// Let the writer run before arming a timer: most often the message is
	// written by the time this goroutine runs again.
	runtime.Gosched()
	if fired(done) {
		return true
	}
	t := timers.Get().(*time.Timer)
	defer func() {
		t.Stop()
		timers.Put(t)
	}()
	for {
		n := s.written.Load()
		if s.stuck.Load() == n+1 {
			return false
		}
		t.Reset(stallGrace)
		select {
		case <-done:
			return true
		case <-gone:
			return false
		case <-t.C:
		}
		if s.written.Load() == n {
			s.stuck.Store(n + 1)
			return false
		}
	}
}

var timers = sync.Pool{New: func() any { return time.NewTimer(time.Hour) }}

// queued is what closes as each message of soon that is still to be written
// gets written.
func (s *Session) queued() []chan struct{} {
	s.mu.Lock()
	defer s.mu.Unlock()
	var out []chan struct{}
	for done := range s.leaving {
		out = append(out, done)
	}
	return out
}

// flush waits for the messages that Closes left to be written, unless the
// session ends or the link stalls. The first wait that gives up ends them all:
// however many closes are queued, one stall is the most that is waited for.
func (s *Session) flush() {
	for _, done := range s.queued() {
		if !s.await(done, s.done) {
			return
		}
	}
}

// soon runs send, which writes a message, and returns its error. On a stalled
// link it returns nil, leaving send to finish.
func (s *Session) soon(send func() error) error {
	done := make(chan struct{})
	s.mu.Lock()
	if s.leaving == nil {
		s.leaving = map[chan struct{}]bool{}
	}
	s.leaving[done] = true
	s.mu.Unlock()
	var err error
	s.spawn(func() {
		err = send()
		s.mu.Lock()
		delete(s.leaving, done)
		s.mu.Unlock()
		close(done)
	})
	if !s.await(done, nil) {
		return nil
	}
	return err
}

// spawn runs job on another goroutine, the parked one if there is one. A new
// goroutine would grow its stack again to write a message.
func (s *Session) spawn(job func()) {
	select {
	case s.jobs <- job:
	default:
		go s.work(job)
	}
}

// work runs job, then waits for the next one, until the session ends. One
// goroutine per session waits so; the others return after their job.
func (s *Session) work(job func()) {
	for {
		job()
		select {
		case s.parked <- struct{}{}:
		default:
			return
		}
		select {
		case job = <-s.jobs:
			<-s.parked
		case <-s.done:
			return
		}
	}
}

// farewell sends a message that gives name (an endpoint, a listener's address)
// up, as soon does. It goes after every message of soon queued before it: a
// DETACH does not overtake the data and CLOSE of a stream closed before it.
// Until it is written, a request for name waits for it (see behind), and
// pending keeps further calls from adding another behind it.
func (s *Session) farewell(pending *atomic.Bool, name any, t frame.Type, m proto.Message) error {
	if !pending.CompareAndSwap(false, true) {
		return nil
	}
	before := s.queued()
	sent := make(chan struct{})
	s.mu.Lock()
	if s.owed == nil {
		s.owed = map[any]chan struct{}{}
	}
	s.owed[name] = sent
	s.mu.Unlock()
	return s.soon(func() error {
		defer s.paid(name, sent)
		defer pending.Store(false)
		for _, done := range before {
			select {
			case <-done:
			case <-s.done:
			}
		}
		return s.writeMsg(t, 0, m)
	})
}

// paid ends the wait of those behind sent. A later farewell of name, which
// follows this one, keeps its own place.
func (s *Session) paid(name any, sent chan struct{}) {
	s.mu.Lock()
	if s.owed[name] == sent {
		delete(s.owed, name)
	}
	s.mu.Unlock()
	close(sent)
}

// behind waits, within ctx, for the farewell of name that is still to be
// written: a request for a name never leaves before the removal the caller
// made earlier, which would then take away what was asked for. A session that
// ends ends the wait, and the request that follows reports it.
func (s *Session) behind(ctx context.Context, name any) error {
	s.mu.Lock()
	sent := s.owed[name]
	s.mu.Unlock()
	if sent == nil {
		return nil
	}
	select {
	case <-sent:
	case <-s.done:
	case <-ctx.Done():
		return ctx.Err()
	}
	return nil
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
