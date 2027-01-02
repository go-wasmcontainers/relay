// SPDX-License-Identifier: BSD-3-Clause

package driver

import (
	"context"
	"io"
	"net"
	"net/netip"
	"syscall"
	"testing"

	"google.golang.org/protobuf/proto"

	"github.com/go-wasmcontainers/relay/frame"
	v1 "github.com/go-wasmcontainers/relay/gen/relayv1"
)

func accepted(t *testing.T, ip string, port uint32) frame.Frame {
	t.Helper()
	p, err := proto.Marshal(&v1.Accepted{SrcIp: ip, SrcPort: port})
	if err != nil {
		t.Fatal(err)
	}
	return frame.Frame{Type: frame.TypeAccept, Stream: 1, Payload: p}
}

// An ACCEPT for a stream whose outcome is already known does not hold the
// read loop.
func TestAcceptNeverBlocksTheReadLoop(t *testing.T) {
	t.Run("repeated", func(t *testing.T) {
		st := testStream(&wire{})
		first, second := accepted(t, "10.0.0.1", 1000), accepted(t, "10.0.0.2", 2000)
		within(t, "three ACCEPTs", func() error {
			st.onFrame(first)
			st.onFrame(second)
			st.onFrame(second)
			return nil
		})
		if err := <-st.accepted; err != nil {
			t.Fatalf("outcome: %v, want the ACCEPT's", err)
		}
		if got, want := st.local, netip.MustParseAddrPort("10.0.0.1:1000"); got != want {
			t.Fatalf("local address %v, want the first one, %v", got, want)
		}
	})
	t.Run("after a reset", func(t *testing.T) {
		st := testStream(&wire{})
		st.reset(syscall.ECONNRESET)
		f := accepted(t, "10.0.0.1", 1000)
		within(t, "ACCEPT on a reset stream", func() error { st.onFrame(f); return nil })
	})
}

// The end of a stream does not remove a later stream that holds its id.
func TestForgetKeepsALaterStreamWithTheSameID(t *testing.T) {
	w := &wire{}
	old := testStream(w)
	s := old.s
	later := newStream(s, old.id)
	s.streams = map[uint32]*stream{old.id: later}

	old.onFrame(frame.Frame{Type: frame.TypeClose, Stream: old.id})
	within(t, "Close of the old stream", old.Close)

	s.mu.Lock()
	defer s.mu.Unlock()
	if s.streams[old.id] != later {
		t.Fatal("the later stream was removed with the old one")
	}
}

// deaf is a transport on which every write fails.
type deaf struct{ wire }

func (*deaf) WriteMessage(context.Context, []byte) error { return io.ErrClosedPipe }

// An incoming connection whose ACCEPT cannot be written is neither kept nor
// given to Accept.
func TestUnsentAcceptLeavesNoStream(t *testing.T) {
	s := testStream(&wire{}).s
	s.t = &deaf{}
	key := lkey{"p", v1.Protocol_PROTOCOL_TCP, 80}
	l := &Listener{key: key, queue: make(chan *stream, 1), done: make(chan struct{})}
	s.listeners = map[lkey]*Listener{key: l}
	s.streams = map[uint32]*stream{}

	s.incoming(2, &v1.Incoming{PortId: "p", ListenPort: 80})

	if len(s.streams) != 0 || len(l.queue) != 0 {
		t.Fatalf("%d streams kept, %d queued, want none", len(s.streams), len(l.queue))
	}
}

// The relay cannot put a connection on an id this side allocates: the stream
// that holds or will hold it is not replaced, and the session ends.
func TestIncomingOnAClientIDEndsTheSession(t *testing.T) {
	_, s, _ := newFar(t)
	s.mu.Lock()
	mine := newStream(s, s.nextID)
	s.streams[mine.id] = mine
	s.mu.Unlock()
	l := &Listener{key: lkey{"p", v1.Protocol_PROTOCOL_TCP, 80}, queue: make(chan *stream, 1), done: make(chan struct{})}
	s.mu.Lock()
	s.listeners[l.key] = l
	s.mu.Unlock()

	within(t, "the incoming connection", func() error {
		s.incoming(mine.id, &v1.Incoming{PortId: "p", ListenPort: 80})
		return nil
	})

	if s.Err() == nil {
		t.Error("the session still runs")
	}
	if len(l.queue) != 0 {
		t.Error("the connection was queued")
	}
}

// A listener or socket closed after its port was bound again leaves the new
// one alone, and sends nothing that would unbind it at the relay.
func TestLateCloseKeepsTheNewBinding(t *testing.T) {
	w := &wire{}
	s := testStream(w).s
	e := &Endpoint{s: s, port: &v1.Port{Id: "p"}}
	key := lkey{"p", v1.Protocol_PROTOCOL_TCP, 80}
	old := &Listener{e: e, key: key, done: make(chan struct{})}
	now := &Listener{e: e, key: key, done: make(chan struct{})}
	s.listeners = map[lkey]*Listener{key: now}

	ukey := lkey{"p", v1.Protocol_PROTOCOL_UDP, 53}
	oldPC := &PacketConn{e: e, key: ukey, q: newDgramQueue()}
	nowPC := &PacketConn{e: e, key: ukey, q: newDgramQueue()}
	s.packets = map[lkey]*PacketConn{ukey: nowPC}

	within(t, "the late closes", func() error {
		if err := old.Close(); err != nil {
			return err
		}
		return oldPC.Close()
	})
	if _, err := old.Accept(); err != net.ErrClosed {
		t.Errorf("Accept on the closed listener: %v, want net.ErrClosed", err)
	}
	s.mu.Lock()
	l, pc := s.listeners[key], s.packets[ukey]
	s.mu.Unlock()
	if l != now {
		t.Error("the new listener was removed by the old one's Close")
	}
	if pc != nowPC {
		t.Error("the new socket was removed by the old one's Close")
	}
	if got := w.frames(); len(got) != 0 {
		t.Errorf("sent %v, want nothing", got)
	}

	// The current ones still unbind.
	within(t, "the current closes", func() error {
		if err := now.Close(); err != nil {
			return err
		}
		return nowPC.Close()
	})
	s.mu.Lock()
	defer s.mu.Unlock()
	if len(s.listeners) != 0 || len(s.packets) != 0 {
		t.Errorf("still bound: %d listeners, %d sockets", len(s.listeners), len(s.packets))
	}
}
