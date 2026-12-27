// SPDX-License-Identifier: BSD-3-Clause

package driver

import (
	"context"
	"errors"
	"slices"
	"testing"
	"time"

	"google.golang.org/protobuf/proto"

	"github.com/go-wasmcontainers/relay/frame"
	v1 "github.com/go-wasmcontainers/relay/gen/relayv1"
)

// Messages about one name, a container's endpoint or a listener's address,
// leave in the order of the calls.

// named is what was written about endpoints and addresses, with CLOSE, in
// order, after the ATTACH of newFar.
func (p *far) named() (out []string) {
	p.mu.Lock()
	defer p.mu.Unlock()
	for _, f := range p.got {
		switch f.Type {
		case frame.TypeAttach:
			var m v1.Attach
			_ = proto.Unmarshal(f.Payload, &m)
			out = append(out, "ATTACH "+m.Container)
		case frame.TypeDetach:
			out = append(out, "DETACH")
		case frame.TypeListen:
			out = append(out, "LISTEN")
		case frame.TypeUnlisten:
			out = append(out, "UNLISTEN")
		case frame.TypeClose:
			out = append(out, "CLOSE")
		}
	}
	return out[1:]
}

func (p *far) wantNamed(t *testing.T, want ...string) {
	t.Helper()
	for until := time.Now().Add(promptly); len(p.named()) < len(want) && time.Now().Before(until); {
		time.Sleep(time.Millisecond)
	}
	time.Sleep(20 * time.Millisecond) // and nothing more
	if got := p.named(); !slices.Equal(got, want) {
		t.Errorf("sent %q, want %q", got, want)
	}
}

// stalledClose leaves the link stalled, with a stream's CLOSE given up.
func stalledClose(t *testing.T, p *far, s *Session, e *Endpoint) {
	t.Helper()
	c := dialPeer(t, e)
	occupy(t, p, s)
	if err := c.Close(); err != nil {
		t.Fatal(err)
	}
}

func attaching(s *Session, ctx context.Context, name string) chan error {
	out := make(chan error, 1)
	go func() {
		_, err := s.Attach(ctx, name)
		out <- err
	}()
	return out
}

func TestAnAttachFollowsTheDetachBeforeIt(t *testing.T) {
	stallAfter(t, 100*time.Millisecond)
	p, s, e := newFar(t)
	stalledClose(t, p, s, e)
	if err := e.Detach(); err != nil {
		t.Fatal(err)
	}
	done := attaching(s, context.Background(), "c")
	time.Sleep(20 * time.Millisecond)
	p.resume()
	if err := <-done; err != nil {
		t.Fatal(err)
	}
	p.wantNamed(t, "CLOSE", "DETACH", "ATTACH c")
}

func TestQuickDetachAndAttachStayInOrder(t *testing.T) {
	stallAfter(t, 50*time.Millisecond)
	p, s, e := newFar(t)
	var want []string
	p.set(func() { p.delay = 150 * time.Millisecond })
	for range 3 {
		c := dialPeer(t, e)
		if err := c.Close(); err != nil {
			t.Fatal(err)
		}
		if err := e.Detach(); err != nil {
			t.Fatal(err)
		}
		var err error
		if e, err = s.Attach(context.Background(), "c"); err != nil {
			t.Fatal(err)
		}
		want = append(want, "CLOSE", "DETACH", "ATTACH c")
	}
	p.wantNamed(t, want...)
}

// Of two DETACHes of a container still to be written, an Attach waits for the
// later one, also once the earlier one is written.
func TestAnAttachFollowsTheLatestDetach(t *testing.T) {
	stallAfter(t, 100*time.Millisecond)
	p, s, first := newFar(t)
	second, err := s.Attach(context.Background(), "c")
	if err != nil {
		t.Fatal(err)
	}
	c := dialPeer(t, second)
	occupy(t, p, s)
	if err := first.Detach(); err != nil {
		t.Fatal(err)
	}
	if err := c.Close(); err != nil {
		t.Fatal(err)
	}
	if err := second.Detach(); err != nil {
		t.Fatal(err)
	}
	p.set(func() { p.delay = 300 * time.Millisecond })
	p.resume()
	for until := time.Now().Add(promptly); !slices.Contains(p.named(), "DETACH") && time.Now().Before(until); {
		time.Sleep(time.Millisecond)
	}
	if err := <-attaching(s, context.Background(), "c"); err != nil {
		t.Fatal(err)
	}
	p.wantNamed(t, "ATTACH c", "DETACH", "CLOSE", "DETACH", "ATTACH c")
}

func TestAListenFollowsTheUnlistenBeforeIt(t *testing.T) {
	for _, network := range []string{"tcp", "udp"} {
		t.Run(network, func(t *testing.T) {
			stallAfter(t, 100*time.Millisecond)
			p, s, e := newFar(t)
			listen := func() (func() error, error) {
				if network == "udp" {
					pc, err := e.ListenPacket(context.Background(), network, 80)
					if err != nil {
						return nil, err
					}
					return pc.Close, nil
				}
				l, err := e.Listen(context.Background(), network, 80)
				if err != nil {
					return nil, err
				}
				return l.Close, nil
			}
			end, err := listen()
			if err != nil {
				t.Fatal(err)
			}
			stalledClose(t, p, s, e)
			if err := end(); err != nil {
				t.Fatal(err)
			}
			done := make(chan error, 1)
			go func() { _, err := listen(); done <- err }()
			time.Sleep(20 * time.Millisecond)
			p.resume()
			if err := <-done; err != nil {
				t.Fatal(err)
			}
			p.wantNamed(t, "LISTEN", "CLOSE", "UNLISTEN", "LISTEN")
		})
	}
}

// The wait behind a farewell is the caller's to bound, and an ATTACH whose
// context ended is not sent.
func TestAContextEndsTheWaitBehindADetach(t *testing.T) {
	stallAfter(t, 100*time.Millisecond)
	p, s, e := newFar(t)
	stalledClose(t, p, s, e)
	if err := e.Detach(); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 100*time.Millisecond)
	defer cancel()
	err := within(t, "Attach", func() error { _, err := s.Attach(ctx, "c"); return err })
	if !errors.Is(err, context.DeadlineExceeded) {
		t.Errorf("Attach = %v", err)
	}
	p.resume()
	p.wantNamed(t, "CLOSE", "DETACH")
}

// A DETACH that the transport never gives back does not keep an Attach once the
// session has ended.
func TestSessionEndEndsTheWaitBehindADetach(t *testing.T) {
	stallAfter(t, 100*time.Millisecond)
	p, s, e := newFar(t)
	p.stop()
	if err := e.Detach(); err != nil {
		t.Fatal(err)
	}
	done := attaching(s, context.Background(), "c")
	time.Sleep(20 * time.Millisecond)
	if err := s.Close(); err != nil {
		t.Fatal(err)
	}
	if err := within(t, "Attach", func() error { return <-done }); err == nil {
		t.Error("Attach succeeded on an ended session")
	}
}

func TestAnotherNameDoesNotWaitForADetach(t *testing.T) {
	stallAfter(t, 100*time.Millisecond)
	p, s, e := newFar(t)
	stalledClose(t, p, s, e)
	if err := e.Detach(); err != nil {
		t.Fatal(err)
	}
	done := attaching(s, context.Background(), "d")
	time.Sleep(20 * time.Millisecond)
	p.resume()
	if err := <-done; err != nil {
		t.Fatal(err)
	}
	p.wantNamed(t, "CLOSE", "ATTACH d", "DETACH")
}

// queueClose queues a close that writes nothing until release closes: what is
// taken back after it waits for it, with the turn to write free.
func queueClose(t *testing.T, s *Session, release <-chan struct{}) {
	t.Helper()
	if err := s.soon(func() error { <-release; return nil }); err != nil {
		t.Fatal(err)
	}
}

// A close queued before a Detach or a Listener.Close holds the removal back
// although no write holds the turn: a request for the same name whose context
// has ended still sends nothing ahead of it.
func TestAnEndedContextSendsNothingAheadOfARemoval(t *testing.T) {
	ended, cancel := context.WithCancel(context.Background())
	cancel()
	for name, c := range map[string]struct {
		remove func(t *testing.T, s *Session, e *Endpoint, release <-chan struct{}) (again func() error)
		before []string
		after  []string
	}{
		"attach": {func(t *testing.T, s *Session, e *Endpoint, release <-chan struct{}) func() error {
			queueClose(t, s, release)
			if err := e.Detach(); err != nil {
				t.Fatal(err)
			}
			return func() error { _, err := s.Attach(ended, "c"); return err }
		}, nil, []string{"DETACH"}},
		"listen": {func(t *testing.T, s *Session, e *Endpoint, release <-chan struct{}) func() error {
			l, err := e.Listen(context.Background(), "tcp", 80)
			if err != nil {
				t.Fatal(err)
			}
			queueClose(t, s, release)
			if err := l.Close(); err != nil {
				t.Fatal(err)
			}
			return func() error { _, err := e.Listen(ended, "tcp", 80); return err }
		}, []string{"LISTEN"}, []string{"LISTEN", "UNLISTEN"}},
	} {
		t.Run(name, func(t *testing.T) {
			stallAfter(t, 20*time.Millisecond)
			p, s, e := newFar(t)
			release := make(chan struct{})
			again := c.remove(t, s, e, release)
			if err := within(t, name, again); !errors.Is(err, context.Canceled) {
				t.Errorf("%s = %v", name, err)
			}
			p.wantNamed(t, c.before...)
			close(release)
			p.wantNamed(t, c.after...)
		})
	}
}
