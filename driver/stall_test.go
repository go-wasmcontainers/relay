// SPDX-License-Identifier: BSD-3-Clause

package driver

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"net/netip"
	"os"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"google.golang.org/protobuf/proto"

	"github.com/go-wasmcontainers/relay/frame"
	v1 "github.com/go-wasmcontainers/relay/gen/relayv1"
)

// Closing, and calls with a context or a deadline, on a connection whose peer
// has stopped reading.

// promptly is well under the time a transport takes to give a write up, and
// well over what a Close or an ended context needs.
const promptly = 3 * time.Second

// far is a relay at the other end of a Transport of the caller's own: its
// WriteMessage pays no attention to the context. After stop, writes block
// until resume.
type far struct {
	in, gone chan []byte

	mu      sync.Mutex
	got     []frame.Frame
	stopped chan struct{} // writes wait for it to close
	blocked int           // writes that are waiting or have waited
	delay   time.Duration // each write takes this long
	silent  bool          // CONNECT, ATTACH and LISTEN get no answer
	quiet   bool          // writes are dropped, and allocate nothing
}

func (p *far) ReadMessage(context.Context) ([]byte, error) {
	select {
	case b := <-p.in:
		return b, nil
	case <-p.gone:
		return nil, io.EOF
	}
}

func (p *far) Close(string) error {
	close(p.gone)
	return nil
}

func (p *far) WriteMessage(_ context.Context, msg []byte) error {
	p.mu.Lock()
	quiet := p.quiet
	p.mu.Unlock()
	if quiet {
		return nil
	}
	f, err := frame.Decode(msg)
	if err != nil {
		return err
	}
	f.Payload = slices.Clone(f.Payload)
	p.mu.Lock()
	stopped, delay := p.stopped, p.delay
	if stopped != nil {
		p.blocked++
	}
	p.mu.Unlock()
	if stopped != nil {
		<-stopped
	}
	time.Sleep(delay)
	p.mu.Lock()
	p.got = append(p.got, f)
	silent := p.silent
	p.mu.Unlock()
	switch {
	case f.Type == frame.TypeHello:
		p.answer(frame.TypeWelcome, 0, &v1.Welcome{})
	case silent:
	case f.Type == frame.TypeAttach:
		p.answer(frame.TypeAttached, f.Stream, &v1.Attached{Port: &v1.Port{Id: "p", Ip: "10.42.0.2"}})
	case f.Type == frame.TypeListen:
		p.answer(frame.TypeListening, f.Stream, &v1.Listening{Port: 80})
	case f.Type == frame.TypeConnect:
		p.answer(frame.TypeAccept, f.Stream, &v1.Accepted{SrcIp: "10.42.0.2", SrcPort: 40000})
	}
	return nil
}

func (p *far) answer(t frame.Type, id uint32, m proto.Message) {
	payload, _ := proto.Marshal(m)
	b, _ := frame.Encode(frame.Frame{Type: t, Stream: id, Payload: payload})
	p.in <- b
}

func (p *far) stop() {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.stopped = make(chan struct{})
}

func (p *far) resume() {
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.stopped != nil {
		close(p.stopped)
		p.stopped = nil
	}
}

func (p *far) set(f func()) {
	p.mu.Lock()
	defer p.mu.Unlock()
	f()
}

// sentTypes are the types written since the session and the endpoint were set
// up.
func (p *far) sentTypes() (out []frame.Type) {
	p.mu.Lock()
	defer p.mu.Unlock()
	for _, f := range p.got {
		if f.Type != frame.TypeHello && f.Type != frame.TypeAttach {
			out = append(out, f.Type)
		}
	}
	return out
}

func (p *far) waitSent(t *testing.T, want ...frame.Type) {
	t.Helper()
	for until := time.Now().Add(promptly); len(p.sentTypes()) < len(want) && time.Now().Before(until); {
		time.Sleep(time.Millisecond)
	}
	time.Sleep(20 * time.Millisecond) // and nothing more
	if got := p.sentTypes(); !slices.Equal(got, want) {
		t.Errorf("sent %v, want %v", got, want)
	}
}

// waitBlocked waits for n writes to be stuck in the transport.
func (p *far) waitBlocked(t *testing.T, n int) {
	t.Helper()
	for until := time.Now().Add(promptly); ; time.Sleep(time.Millisecond) {
		p.mu.Lock()
		got := p.blocked
		p.mu.Unlock()
		if got >= n {
			return
		}
		if time.Now().After(until) {
			t.Fatalf("%d writes blocked, want %d", got, n)
		}
	}
}

func newFar(t *testing.T) (*far, *Session, *Endpoint) {
	t.Helper()
	p := &far{in: make(chan []byte, 64), gone: make(chan []byte)}
	s, err := Dial(context.Background(), p)
	if err != nil {
		t.Fatal(err)
	}
	e, err := s.Attach(context.Background(), "c")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { p.resume(); _ = s.Close() })
	return p, s, e
}

var peerAddr = netip.MustParseAddrPort("10.42.0.3:80")

func dialPeer(t *testing.T, e *Endpoint) net.Conn {
	t.Helper()
	c, err := e.Dial(context.Background(), "tcp", peerAddr)
	if err != nil {
		t.Fatal(err)
	}
	return c
}

// within runs f, which has to return promptly.
func within(t *testing.T, what string, f func() error) error {
	t.Helper()
	ch := make(chan error, 1)
	go func() { ch <- f() }()
	select {
	case err := <-ch:
		return err
	case <-time.After(promptly):
		t.Fatalf("%s did not return", what)
		return nil
	}
}

// occupy leaves a write stuck in the transport, holding the session's turn.
func occupy(t *testing.T, p *far, s *Session) {
	t.Helper()
	p.stop()
	go func() { _ = s.Reauth("token") }()
	p.waitBlocked(t, 1)
}

func TestStreamCloseDoesNotWaitForAStalledWrite(t *testing.T) {
	stallAfter(t, 200*time.Millisecond)
	for name, end := range map[string]func(net.Conn) error{
		"Close":      net.Conn.Close,
		"CloseWrite": func(c net.Conn) error { return c.(interface{ CloseWrite() error }).CloseWrite() },
	} {
		t.Run(name, func(t *testing.T) {
			p, _, e := newFar(t)
			c := dialPeer(t, e)
			p.stop()
			wrote := make(chan error, 1)
			go func() { _, err := c.Write([]byte("data")); wrote <- err }()
			p.waitBlocked(t, 1)
			if err := within(t, name, func() error { return end(c) }); err != nil {
				t.Errorf("%s = %v", name, err)
			}
			p.resume()
			if err := <-wrote; err != nil {
				t.Errorf("Write = %v", err)
			}
			// What Write accepted, then CLOSE.
			p.waitSent(t, frame.TypeConnect, frame.TypeData, frame.TypeClose)
		})
	}
}

func TestPortCloseDoesNotWaitForAStalledWrite(t *testing.T) {
	stallAfter(t, 200*time.Millisecond)
	ctx := context.Background()
	for name, c := range map[string]struct {
		open func(*Endpoint) (func() error, error)
		want []frame.Type
	}{
		"listener": {func(e *Endpoint) (func() error, error) {
			l, err := e.Listen(ctx, "tcp", 80)
			if err != nil {
				return nil, err
			}
			return l.Close, nil
		}, []frame.Type{frame.TypeListen, frame.TypeReauth, frame.TypeUnlisten}},
		"packet listener": {func(e *Endpoint) (func() error, error) {
			pc, err := e.ListenPacket(ctx, "udp", 80)
			if err != nil {
				return nil, err
			}
			return pc.Close, nil
		}, []frame.Type{frame.TypeListen, frame.TypeReauth, frame.TypeUnlisten}},
		"endpoint": {func(e *Endpoint) (func() error, error) { return e.Detach, nil },
			[]frame.Type{frame.TypeReauth, frame.TypeDetach}},
	} {
		t.Run(name, func(t *testing.T) {
			p, s, e := newFar(t)
			end, err := c.open(e)
			if err != nil {
				t.Fatal(err)
			}
			occupy(t, p, s)
			if err := within(t, "Close", end); err != nil {
				t.Errorf("Close = %v", err)
			}
			// Another call adds nothing while the first is still to be written.
			if err := within(t, "a second Close", end); err != nil {
				t.Errorf("second Close = %v", err)
			}
			p.resume()
			p.waitSent(t, c.want...)
		})
	}
}

func dialFor(t *testing.T, e *Endpoint, d time.Duration) error {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), d)
	defer cancel()
	return within(t, "Dial", func() error {
		_, err := e.Dial(ctx, "tcp", peerAddr)
		return err
	})
}

// noStreams asserts that a Dial which failed has let its stream go.
func noStreams(t *testing.T, s *Session) {
	t.Helper()
	s.mu.Lock()
	defer s.mu.Unlock()
	if n := len(s.streams); n != 0 {
		t.Errorf("%d streams left", n)
	}
}

func TestContextEndsAWaitForTheTurn(t *testing.T) {
	p, s, e := newFar(t)
	occupy(t, p, s)
	if err := dialFor(t, e, 20*time.Millisecond); !errors.Is(err, context.DeadlineExceeded) {
		t.Errorf("Dial = %v", err)
	}
	noStreams(t, s)
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Millisecond)
	defer cancel()
	if err := within(t, "Attach", func() error { _, err := s.Attach(ctx, "d"); return err }); !errors.Is(err, context.DeadlineExceeded) {
		t.Errorf("Attach = %v", err)
	}
	p.resume()
	// Neither was written, so there is nothing to take back.
	p.waitSent(t, frame.TypeReauth)
}

func TestContextEndsADialWhoseConnectIsStalled(t *testing.T) {
	p, s, e := newFar(t)
	p.stop()
	if err := dialFor(t, e, 20*time.Millisecond); !errors.Is(err, context.DeadlineExceeded) {
		t.Errorf("Dial = %v", err)
	}
	noStreams(t, s)
	p.resume()
	p.waitSent(t, frame.TypeConnect, frame.TypeReset)
}

// The CONNECT went out and has no answer; then the peer stops reading, so that
// the RESET cannot go out either.
func TestContextEndsADialWhoseResetIsStalled(t *testing.T) {
	p, s, e := newFar(t)
	p.set(func() { p.silent = true })
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	dialled := make(chan error, 1)
	go func() {
		_, err := e.Dial(ctx, "tcp", peerAddr)
		dialled <- err
	}()
	p.waitSent(t, frame.TypeConnect)
	occupy(t, p, s)
	cancel()
	if err := within(t, "Dial", func() error { return <-dialled }); !errors.Is(err, context.Canceled) {
		t.Errorf("Dial = %v", err)
	}
	noStreams(t, s)
	p.resume()
	p.waitSent(t, frame.TypeConnect, frame.TypeReauth, frame.TypeReset)
}

func TestWriteDeadlineEndsAWaitForTheTurn(t *testing.T) {
	for name, set := range map[string]bool{"set before": true, "set while waiting": false} {
		t.Run(name, func(t *testing.T) {
			p, s, e := newFar(t)
			c := dialPeer(t, e)
			occupy(t, p, s)
			soonAfter := func() { _ = c.SetWriteDeadline(time.Now().Add(50 * time.Millisecond)) }
			if set {
				soonAfter()
			}
			wrote := func() chan written {
				ch := make(chan written, 1)
				go func() {
					n, err := c.Write([]byte("data"))
					ch <- written{n, err}
				}()
				return ch
			}
			// One waits for the session's turn, one behind it for the stream's.
			first := wrote()
			time.Sleep(10 * time.Millisecond)
			second := wrote()
			if !set {
				time.Sleep(10 * time.Millisecond)
				soonAfter()
			}
			for _, ch := range []chan written{first, second} {
				if r := result(t, ch); r.n != 0 || !errors.Is(r.err, os.ErrDeadlineExceeded) {
					t.Errorf("Write = %d, %v", r.n, r.err)
				}
			}
			st := c.(*stream)
			st.mu.Lock()
			credit := st.credit
			st.mu.Unlock()
			if credit != st.window {
				t.Errorf("credit = %d of %d: nothing was sent", credit, st.window)
			}
			p.resume()
			p.waitSent(t, frame.TypeConnect, frame.TypeReauth)
		})
	}
}

// A Transport whose WriteMessage never returns: ending the session still ends
// every wait for a turn.
func TestSessionCloseEndsEveryWait(t *testing.T) {
	stallAfter(t, 200*time.Millisecond)
	p, s, e := newFar(t)
	a, b := dialPeer(t, e), dialPeer(t, e)
	occupy(t, p, s)
	calls := map[string]func() error{
		"Write":  func() error { _, err := a.Write([]byte("data")); return err },
		"second": func() error { _, err := a.Write([]byte("data")); return err },
		"Reauth": func() error { return s.Reauth("other") },
		// Two, so that both have to leave the turn where it is.
		"again": func() error { return s.Reauth("third") },
		"Dial":  func() error { _, err := e.Dial(context.Background(), "tcp", peerAddr); return err },
	}
	ended := map[string]chan error{}
	for name, f := range calls {
		ch := make(chan error, 1)
		ended[name] = ch
		go func() { ch <- f() }()
	}
	time.Sleep(20 * time.Millisecond)
	if err := within(t, "stream Close", b.Close); err != nil {
		t.Errorf("stream Close = %v", err)
	}
	if err := within(t, "session Close", s.Close); err != nil {
		t.Errorf("session Close = %v", err)
	}
	for name, ch := range ended {
		if err := within(t, name, func() error { return <-ch }); err == nil {
			t.Errorf("%s = nil on an ended session", name)
		}
	}
}

// A peer that reads slowly, with several writers queued: Close waits for its
// CLOSE, and every accepted byte goes out before its stream's CLOSE.
func TestSlowPeerLosesNothingAtClose(t *testing.T) {
	p, _, e := newFar(t)
	var conns []net.Conn
	for range 8 {
		conns = append(conns, dialPeer(t, e))
	}
	p.set(func() { p.delay = 100 * time.Millisecond })
	type total struct {
		id uint32
		n  int
	}
	totals := make(chan total, len(conns))
	for _, c := range conns {
		go func() {
			n, _ := c.Write(make([]byte, 64<<10))
			totals <- total{c.(*stream).id, n}
		}()
	}
	time.Sleep(20 * time.Millisecond)
	var closed sync.WaitGroup
	for _, c := range conns {
		closed.Go(func() { _ = c.Close() })
	}
	closed.Wait()
	accepted := map[uint32]int{}
	for range conns {
		got := <-totals
		accepted[got.id] = got.n
	}
	closes := func() (n int) {
		for _, typ := range p.sentTypes() {
			if typ == frame.TypeClose {
				n++
			}
		}
		return n
	}
	for until := time.Now().Add(10 * time.Second); closes() < len(conns); time.Sleep(10 * time.Millisecond) {
		if time.Now().After(until) {
			t.Fatalf("%d CLOSEs of %d", closes(), len(conns))
		}
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	over := map[uint32]bool{}
	for _, f := range p.got {
		switch f.Type {
		case frame.TypeData:
			if over[f.Stream] {
				t.Errorf("stream %d: DATA after CLOSE", f.Stream)
			}
			accepted[f.Stream] -= len(f.Payload)
		case frame.TypeClose:
			over[f.Stream] = true
		}
	}
	for id, n := range accepted {
		if n != 0 {
			t.Errorf("stream %d: %d accepted bytes not sent", id, n)
		}
	}
}

// A message that cannot be built is refused, and nothing is written for it.
func TestARequestThatCannotBeBuiltIsNotSent(t *testing.T) {
	for name, container := range map[string]string{
		"not UTF-8": "\xff",
		"too large": strings.Repeat("x", frame.MaxPayload+1),
	} {
		t.Run(name, func(t *testing.T) {
			p, s, _ := newFar(t)
			err := within(t, "Attach", func() error { _, err := s.Attach(context.Background(), container); return err })
			if err == nil {
				t.Error("Attach = nil")
			}
			if name == "too large" && !errors.Is(err, frame.ErrTooLarge) {
				t.Errorf("Attach = %v", err)
			}
			p.waitSent(t)
		})
	}
}

func TestNothingIsWrittenOnAnEndedSession(t *testing.T) {
	p, s, _ := newFar(t)
	_ = s.Close()
	if err := s.Reauth("token"); err == nil {
		t.Error("Reauth = nil on an ended session")
	}
	p.waitSent(t)
}

// A write deadline ends the wait behind a chunk that is in the transport.
func TestWriteDeadlineEndsAWaitForTheStreamsTurn(t *testing.T) {
	p, _, e := newFar(t)
	c := dialPeer(t, e)
	p.stop()
	first := make(chan error, 1)
	go func() { _, err := c.Write([]byte("data")); first <- err }()
	p.waitBlocked(t, 1)
	_ = c.SetWriteDeadline(time.Now().Add(50 * time.Millisecond))
	err := within(t, "Write", func() error { _, err := c.Write([]byte("more")); return err })
	if !errors.Is(err, os.ErrDeadlineExceeded) {
		t.Errorf("Write = %v", err)
	}
	p.resume()
	if err := <-first; err != nil {
		t.Errorf("first Write = %v", err)
	}
}

// A context that cannot end needs no goroutine to write under it: such a write
// costs what any other does.
func TestAContextThatCannotEndCostsNothing(t *testing.T) {
	p, s, _ := newFar(t)
	p.set(func() { p.quiet = true })
	m := &v1.Hello{Version: frame.Version, SessionToken: "token"}
	plain := testing.AllocsPerRun(100, func() { _ = s.writeMsg(frame.TypeReauth, 0, m) })
	with := testing.AllocsPerRun(100, func() { _, _ = s.writeContext(context.Background(), frame.TypeReauth, 0, m) })
	if with > plain {
		t.Errorf("%v allocations under a context, %v without", with, plain)
	}
}

// A deadline already passed needs no timer.
func TestAPassedDeadlineCostsNothing(t *testing.T) {
	_, _, e := newFar(t)
	st := dialPeer(t, e).(*stream)
	busy := make(chan struct{})
	st.mu.Lock()
	defer st.mu.Unlock()
	st.wdl = time.Now().Add(-time.Second)
	var err error
	if n := testing.AllocsPerRun(100, func() { _, err = st.turn(busy) }); n != 0 {
		t.Errorf("%v allocations", n)
	}
	if !errors.Is(err, os.ErrDeadlineExceeded) {
		t.Errorf("turn = %v", err)
	}
}

// A stream whose state changes while it waits for the session's turn, here
// because data keeps arriving on it and its write deadline keeps being put off,
// keeps its place among the other writers.
func TestAWakeUpDoesNotLoseThePlaceInTheQueue(t *testing.T) {
	var wg sync.WaitGroup
	t.Cleanup(wg.Wait)
	p, _, e := newFar(t)
	const writers = 9
	conns := make([]net.Conn, writers)
	for i := range conns {
		conns[i] = dialPeer(t, e)
	}
	fed := conns[0].(*stream).id
	stop := make(chan struct{})
	t.Cleanup(func() { close(stop) })
	p.set(func() { p.delay = time.Millisecond })
	for _, c := range conns {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for {
				if _, err := c.Write([]byte("chunk")); err != nil {
					return
				}
			}
		}()
	}
	data, err := frame.Encode(frame.Frame{Type: frame.TypeData, Stream: fed, Payload: []byte("in")})
	if err != nil {
		t.Fatal(err)
	}
	wg.Add(1)
	go func() {
		defer wg.Done()
		tick := time.NewTicker(5 * time.Millisecond)
		defer tick.Stop()
		for {
			select {
			case <-stop:
				return
			case <-tick.C:
			}
			_ = conns[0].SetWriteDeadline(time.Now().Add(time.Hour))
			select {
			case p.in <- data:
			case <-stop:
				return
			}
		}
	}()
	count := func(typ frame.Type) (own, others int) {
		p.mu.Lock()
		defer p.mu.Unlock()
		for _, f := range p.got {
			switch {
			case f.Type != typ:
			case f.Stream == fed:
				own++
			default:
				others++
			}
		}
		return own, others
	}
	time.Sleep(500 * time.Millisecond)
	// A fair share is as much as each of the others; a quarter of it will do.
	if own, others := count(frame.TypeData); own < others/(writers-1)/4 {
		t.Errorf("the stream receiving data sent %d chunks, the %d others %d", own, writers-1, others)
	}
	if err := within(t, "CloseWrite", conns[0].(*stream).CloseWrite); err != nil {
		t.Fatal(err)
	}
	for until := time.Now().Add(promptly); ; time.Sleep(time.Millisecond) {
		if sent, _ := count(frame.TypeClose); sent == 1 {
			break
		}
		if time.Now().After(until) {
			t.Fatalf("CLOSE not sent %v after CloseWrite returned", promptly)
		}
	}
}

// stallAfter shortens stallGrace for the test. Call it before newFar.
func stallAfter(t *testing.T, d time.Duration) {
	t.Helper()
	was := stallGrace
	stallGrace = d
	t.Cleanup(func() { stallGrace = was })
}

// On a peer that stopped reading, Session.Close gives the pending close up, and
// at once if the session fails meanwhile.
func TestSessionCloseDoesNotWaitForAStalledPeer(t *testing.T) {
	for name, fails := range map[string]bool{"stalled": false, "stalled, then lost": true} {
		t.Run(name, func(t *testing.T) {
			stallAfter(t, 100*time.Millisecond)
			p, s, e := newFar(t)
			c := dialPeer(t, e)
			p.stop()
			if err := c.Close(); err != nil {
				t.Fatal(err)
			}
			p.waitBlocked(t, 1)
			if fails {
				stallGrace = time.Hour
				s.stuck.Store(0)
				time.AfterFunc(100*time.Millisecond, func() { close(p.in) })
			}
			if err := within(t, "Session.Close", s.Close); err != nil {
				t.Fatal(err)
			}
		})
	}
}

// Only the first to find the link stalled waits to find it out.
// A message that was written is reported written, although the link has been
// found stalled since.
func TestAWrittenMessageIsNotGivenUp(t *testing.T) {
	s := new(Session)
	s.stuck.Store(s.written.Load() + 1)
	done := make(chan struct{})
	if s.await(done, nil) {
		t.Fatal("await = true for a message still to be written on a stalled link")
	}
	close(done)
	if !s.await(done, nil) {
		t.Error("await = false for a written message")
	}
}

// One stall is the most Session.Close waits for, however many closes are queued:
// a message written just as it gives up does not start the wait again for the
// next one.
func TestFlushStopsAtTheFirstStall(t *testing.T) {
	stallAfter(t, 20*time.Millisecond)
	s := &Session{done: make(chan struct{})}
	s.leaving = map[chan struct{}]bool{make(chan struct{}): true, make(chan struct{}): true}
	waits := 0
	old := onWait
	onWait = func() {
		if waits++; waits > 1 {
			s.written.Add(1)
		}
	}
	t.Cleanup(func() { onWait = old })
	s.flush()
	if waits != 1 {
		t.Errorf("flush made %d waits on a stalled link, want 1", waits)
	}
}

func TestOneWaitFindsAStalledLink(t *testing.T) {
	stallAfter(t, 500*time.Millisecond)
	p, s, e := newFar(t)
	var conns []net.Conn
	for range 6 {
		conns = append(conns, dialPeer(t, e))
	}
	occupy(t, p, s)
	start := time.Now()
	for _, c := range conns {
		if err := c.Close(); err != nil {
			t.Fatal(err)
		}
	}
	if err := e.Detach(); err != nil {
		t.Fatal(err)
	}
	if err := s.Close(); err != nil {
		t.Fatal(err)
	}
	if d := time.Since(start); d > 2*time.Second {
		t.Errorf("eight closes took %v", d)
	}
}

// Once messages are written again, a Close waits for its own again.
func TestAResumedLinkIsWaitedForAgain(t *testing.T) {
	stallAfter(t, 200*time.Millisecond)
	p, s, e := newFar(t)
	a, b := dialPeer(t, e), dialPeer(t, e)
	occupy(t, p, s)
	if err := a.Close(); err != nil {
		t.Fatal(err)
	}
	p.resume()
	p.waitSent(t, frame.TypeConnect, frame.TypeConnect, frame.TypeReauth, frame.TypeClose)
	p.set(func() { p.delay = 50 * time.Millisecond })
	if err := b.Close(); err != nil {
		t.Fatal(err)
	}
	if got, want := p.wire(b.(*stream).id), []string{"CLOSE"}; !slices.Equal(got, want) {
		t.Errorf("sent %v by the time Close returned, want %v", got, want)
	}
}

// A port given up twice, one after the other, is given up twice on the wire:
// only a message still to be written keeps another from being added.
func TestASecondDetachIsSentOnceTheFirstIsWritten(t *testing.T) {
	p, _, e := newFar(t)
	for range 2 {
		if err := e.Detach(); err != nil {
			t.Fatal(err)
		}
	}
	p.waitSent(t, frame.TypeDetach, frame.TypeDetach)
}

// Credit taken for a chunk that was not sent is announced to the writers, and
// the stream stays writable.
func TestCreditReturnedByAWriteThatGaveUp(t *testing.T) {
	p, s, e := newFar(t)
	c := dialPeer(t, e)
	st := c.(*stream)
	occupy(t, p, s)
	_ = c.SetWriteDeadline(time.Now().Add(100 * time.Millisecond))
	st.mu.Lock()
	changed := st.notify
	st.mu.Unlock()
	if _, err := c.Write([]byte("data")); !errors.Is(err, os.ErrDeadlineExceeded) {
		t.Fatalf("Write = %v", err)
	}
	if !fired(changed) {
		t.Error("the writers were not woken")
	}
	_ = c.SetWriteDeadline(time.Time{})
	p.resume()
	if err := within(t, "a later Write", func() error { _, err := c.Write([]byte("more")); return err }); err != nil {
		t.Errorf("a later Write = %v", err)
	}
}

// A CLOSE waiting behind a Write that the transport never gives back ends with
// the session.
func TestSessionEndReleasesAQueuedClose(t *testing.T) {
	stallAfter(t, 100*time.Millisecond)
	p, s, e := newFar(t)
	c := dialPeer(t, e)
	p.stop()
	t.Cleanup(p.resume)
	go func() { _, _ = c.Write([]byte("data")) }()
	p.waitBlocked(t, 1)
	if err := c.Close(); err != nil {
		t.Fatal(err)
	}
	if err := s.Close(); err != nil {
		t.Fatal(err)
	}
	for until := time.Now().Add(promptly); len(s.queued()) != 0; time.Sleep(time.Millisecond) {
		if time.Now().After(until) {
			t.Fatal("CLOSE still queued on an ended session")
		}
	}
}

// wire is what was written, in order, as "TYPE" or "TYPE:bytes" for DATA of
// stream id. What other streams sent is left out.
func (p *far) wire(id uint32) (out []string) {
	p.mu.Lock()
	defer p.mu.Unlock()
	for _, f := range p.got {
		switch {
		case f.Type == frame.TypeData && f.Stream == id:
			out = append(out, fmt.Sprintf("DATA:%d", len(f.Payload)))
		case f.Type == frame.TypeClose && f.Stream == id:
			out = append(out, "CLOSE")
		case f.Type == frame.TypeDetach:
			out = append(out, "DETACH")
		}
	}
	return out
}

// Close, then Detach, as an engine does when a container ends, on a link busy
// with another stream: the Write still waiting is delivered, then its CLOSE,
// then the DETACH.
func TestCloseThenDetachOnABusyLink(t *testing.T) {
	for name, woken := range map[string]bool{"asleep": false, "woken once": true} {
		t.Run(name, func(t *testing.T) {
			p, _, e := newFar(t)
			other, c := dialPeer(t, e), dialPeer(t, e)
			p.set(func() { p.delay = 400 * time.Millisecond })
			busy := make(chan struct{})
			go func() { defer close(busy); _, _ = other.Write([]byte("busy")) }()
			time.Sleep(20 * time.Millisecond)
			wrote := make(chan written, 1)
			go func() {
				n, err := c.Write(make([]byte, 1000))
				wrote <- written{n, err}
			}()
			time.Sleep(20 * time.Millisecond)
			if woken {
				_ = c.SetWriteDeadline(time.Now().Add(time.Hour))
				time.Sleep(20 * time.Millisecond)
			}
			if err := c.Close(); err != nil {
				t.Errorf("Close = %v", err)
			}
			if err := e.Detach(); err != nil {
				t.Errorf("Detach = %v", err)
			}
			if r := result(t, wrote); r.n != 1000 || r.err != nil {
				t.Errorf("Write = %d, %v", r.n, r.err)
			}
			<-busy
			p.waitSent(t, frame.TypeConnect, frame.TypeConnect, frame.TypeData, frame.TypeData, frame.TypeClose, frame.TypeDetach)
			if got, want := p.wire(c.(*stream).id), []string{"DATA:1000", "CLOSE", "DETACH"}; !slices.Equal(got, want) {
				t.Errorf("sent %v, want %v", got, want)
			}
		})
	}
}

// Close, then Session.Close, on a link that takes long for each message but
// does carry them: the data and the CLOSE are on their way when Session.Close
// returns.
func TestCloseThenSessionCloseOnASlowLink(t *testing.T) {
	p, s, e := newFar(t)
	c := dialPeer(t, e)
	p.set(func() { p.delay = 1500 * time.Millisecond })
	if _, err := c.Write([]byte("data")); err != nil {
		t.Fatal(err)
	}
	if err := c.Close(); err != nil {
		t.Fatal(err)
	}
	if err := s.Close(); err != nil {
		t.Fatal(err)
	}
	if got, want := p.wire(c.(*stream).id), []string{"DATA:4", "CLOSE"}; !slices.Equal(got, want) {
		t.Errorf("sent %v by the time Session.Close returned, want %v", got, want)
	}
}

// A Close that gave the link up leaves its CLOSE to be written: a Detach that
// follows does not get ahead of it, nor of the data before it.
func TestDetachAfterAGivenUpCloseKeepsTheOrder(t *testing.T) {
	stallAfter(t, 200*time.Millisecond)
	p, s, e := newFar(t)
	c := dialPeer(t, e)
	occupy(t, p, s)
	wrote := make(chan written, 1)
	go func() {
		n, err := c.Write([]byte("data"))
		wrote <- written{n, err}
	}()
	time.Sleep(20 * time.Millisecond)
	if err := c.Close(); err != nil {
		t.Errorf("Close = %v", err)
	}
	if err := e.Detach(); err != nil {
		t.Errorf("Detach = %v", err)
	}
	p.resume()
	if r := result(t, wrote); r.n != 4 || r.err != nil {
		t.Errorf("Write = %d, %v", r.n, r.err)
	}
	p.waitSent(t, frame.TypeConnect, frame.TypeReauth, frame.TypeData, frame.TypeClose, frame.TypeDetach)
}
