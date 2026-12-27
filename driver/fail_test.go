// SPDX-License-Identifier: BSD-3-Clause

package driver_test

import (
	"context"
	"errors"
	"net"
	"net/netip"
	"strconv"
	"sync"
	"testing"
	"time"

	"google.golang.org/protobuf/proto"

	"github.com/go-wasmcontainers/relay/driver"
	"github.com/go-wasmcontainers/relay/frame"
	v1 "github.com/go-wasmcontainers/relay/gen/relayv1"
)

// memRelay is a transport that answers in memory, as a relay would.
type memRelay struct {
	in     chan []byte // unbuffered: a send returns once the session reads it
	closed chan struct{}
	once   sync.Once
	ports  int
	// onAttach, if set, runs beside the answer to an ATTACH.
	onAttach func()
	// afterReply, if set, runs before the write of a LISTEN returns.
	afterReply func()
}

func (m *memRelay) ReadMessage(ctx context.Context) ([]byte, error) {
	select {
	case b := <-m.in:
		return b, nil
	case <-m.closed:
		return nil, errors.New("transport closed")
	}
}

func (m *memRelay) send(t frame.Type, id uint32, p proto.Message) {
	var payload []byte
	if p != nil {
		payload, _ = proto.Marshal(p)
	}
	b, _ := frame.Encode(frame.Frame{Type: t, Stream: id, Payload: payload})
	select {
	case m.in <- b:
	case <-m.closed:
	}
}

// WriteMessage is serialised by the session, so ports needs no lock.
func (m *memRelay) WriteMessage(ctx context.Context, b []byte) error {
	f, err := frame.Decode(b)
	if err != nil {
		return err
	}
	switch f.Type {
	case frame.TypeHello:
		go m.send(frame.TypeWelcome, 0, &v1.Welcome{})
	case frame.TypeAttach:
		m.ports++
		go m.send(frame.TypeAttached, f.Stream, &v1.Attached{Port: &v1.Port{Id: "p" + strconv.Itoa(m.ports), Ip: "10.0.0.2"}})
		if m.onAttach != nil {
			go m.onAttach() // while the answer is on its way
		}
	case frame.TypeListen:
		var l v1.Listen
		if err := proto.Unmarshal(f.Payload, &l); err != nil {
			return err
		}
		reply := func() { m.send(frame.TypeListening, f.Stream, &v1.Listening{Port: l.Port}) }
		if m.afterReply == nil {
			go reply()
			return nil
		}
		reply()
		// A frame for no stream: once it is read, the reply is dispatched.
		m.send(frame.TypeWindow, 9999, nil)
		m.afterReply()
	}
	return nil
}

func (m *memRelay) Close(string) error {
	m.once.Do(func() { close(m.closed) })
	return nil
}

func memSession(t *testing.T) (*driver.Session, *memRelay) {
	t.Helper()
	m := &memRelay{in: make(chan []byte), closed: make(chan struct{})}
	s, err := driver.Dial(context.Background(), m)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { s.Close() })
	return s, m
}

func timeout(t *testing.T) context.Context {
	t.Helper()
	c, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	t.Cleanup(cancel)
	return c
}

var peer = netip.MustParseAddrPort("10.0.0.3:53")

func TestCloseWhileEndpointsClose(t *testing.T) {
	ctx := timeout(t)
	for range 20 {
		s, _ := memSession(t)
		var open []interface{ Close() error }
		for range 4 {
			e, err := s.Attach(ctx, "c")
			if err != nil {
				t.Fatal(err)
			}
			for n := range uint16(4) {
				l, err := e.Listen(ctx, "tcp", 1000+n)
				if err != nil {
					t.Fatal(err)
				}
				p, err := e.ListenPacket(ctx, "udp", 2000+n)
				if err != nil {
					t.Fatal(err)
				}
				u, err := e.Dial(ctx, "udp", peer)
				if err != nil {
					t.Fatal(err)
				}
				open = append(open, l, p, u)
			}
		}
		start := make(chan struct{})
		var wg sync.WaitGroup
		for _, c := range open {
			wg.Add(1)
			go func() {
				defer wg.Done()
				<-start
				c.Close()
			}()
		}
		wg.Add(1)
		go func() {
			defer wg.Done()
			<-start
			s.Close()
		}()
		close(start)
		wg.Wait()
	}
}

func TestCloseWhileReplyArrives(t *testing.T) {
	ctx := timeout(t)
	for range 500 {
		s, m := memSession(t)
		done := make(chan struct{})
		m.onAttach = func() {
			defer close(done)
			s.Close()
		}
		s.Attach(ctx, "c")
		<-done
	}
}

// A session that ends between the relay's answer and its use must not hand out
// an endpoint that nothing will close.
func TestNothingOpensOnAnEndedSession(t *testing.T) {
	ctx := timeout(t)
	for _, network := range []string{"tcp", "udp"} {
		s, m := memSession(t)
		e, err := s.Attach(ctx, "c")
		if err != nil {
			t.Fatal(err)
		}
		m.afterReply = func() { s.Close() }
		var got any
		if network == "tcp" {
			l, lerr := e.Listen(ctx, network, 80)
			got, err = l, lerr
		} else {
			p, perr := e.ListenPacket(ctx, network, 53)
			got, err = p, perr
		}
		if err == nil || err != s.Err() {
			t.Errorf("%s listen: %v, %v; want the session's error %v", network, got, err, s.Err())
		}
	}
	s, _ := memSession(t)
	e, err := s.Attach(ctx, "c")
	if err != nil {
		t.Fatal(err)
	}
	s.Close()
	c, err := e.Dial(ctx, "udp", peer)
	if err != nil {
		t.Fatal(err)
	}
	// A deadline, so that a socket left open fails the test instead of
	// hanging it.
	c.SetReadDeadline(time.Now().Add(2 * time.Second))
	if _, err := c.Read(make([]byte, 1)); !errors.Is(err, net.ErrClosed) {
		t.Errorf("read on a socket dialed after the end: %v", err)
	}
	if _, err := c.Write([]byte("x")); err == nil || err.Error() != s.Err().Error() {
		t.Errorf("write on it: %v; want the session's error %v", err, s.Err())
	}
}
