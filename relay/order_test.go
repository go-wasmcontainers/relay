// SPDX-License-Identifier: BSD-3-Clause

package relay_test

import (
	"context"
	"io"
	"net"
	"net/netip"
	"sync"
	"testing"
	"time"

	"github.com/go-wasmcontainers/relay/driver"
	v1 "github.com/go-wasmcontainers/relay/gen/relayv1"
	"github.com/go-wasmcontainers/relay/relay"
)

// held is a driver transport whose writes wait while the link is stopped.
type held struct {
	driver.Transport

	mu      sync.Mutex
	stopped chan struct{}
}

func (h *held) WriteMessage(c context.Context, msg []byte) error {
	h.mu.Lock()
	stopped := h.stopped
	h.mu.Unlock()
	if stopped != nil {
		<-stopped
	}
	return h.Transport.WriteMessage(c, msg)
}

func (h *held) stop() {
	h.mu.Lock()
	defer h.mu.Unlock()
	h.stopped = make(chan struct{})
}

func (h *held) resume() {
	h.mu.Lock()
	defer h.mu.Unlock()
	if h.stopped != nil {
		close(h.stopped)
		h.stopped = nil
	}
}

// heldStudent is a student's session over a link the test can stop.
func (e *env) heldStudent(name string) (*held, *driver.Session) {
	t := e.t
	t.Helper()
	j, err := e.r.Join(e.class.JoinCode, name, nil)
	if err != nil {
		t.Fatal(err)
	}
	cl, err := e.r.Authenticate(j.Token)
	if err != nil {
		t.Fatal(err)
	}
	a, b := relay.Pipe()
	go e.r.Serve(context.Background(), b, cl)
	h := &held{Transport: a}
	s, err := driver.Dial(ctx(t), h)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { h.resume(); s.Close() })
	return h, s
}

// serves shows that from reaches l, and that what it writes arrives.
func serves(t *testing.T, l net.Listener, from, to *driver.Endpoint) {
	t.Helper()
	c, err := from.Dial(ctx(t), "tcp", netip.AddrPortFrom(to.Addr(), 80))
	if err != nil {
		t.Fatalf("Dial: %v", err)
	}
	defer c.Close()
	a, err := l.Accept()
	if err != nil {
		t.Fatalf("Accept: %v", err)
	}
	defer a.Close()
	if _, err := c.Write([]byte("again")); err != nil {
		t.Fatalf("Write: %v", err)
	}
	_ = a.SetReadDeadline(time.Now().Add(5 * time.Second))
	got := make([]byte, 5)
	if _, err := io.ReadFull(a, got); err != nil || string(got) != "again" {
		t.Fatalf("read %q, %v", got, err)
	}
}

// On a link that stalled long enough for the closes to give up, and then
// resumed, what a caller takes again under the same name is its own: the late
// removal of the old one does not take it away.
func TestWhatIsTakenAgainAfterAStallStays(t *testing.T) {
	for name, again := range map[string]func(t *testing.T, s *driver.Session, web *driver.Endpoint, l net.Listener) (*driver.Endpoint, net.Listener){
		"endpoint": func(t *testing.T, s *driver.Session, web *driver.Endpoint, _ net.Listener) (*driver.Endpoint, net.Listener) {
			if err := web.Detach(); err != nil {
				t.Fatal(err)
			}
			web, err := s.Attach(ctx(t), "web")
			if err != nil {
				t.Fatalf("Attach: %v", err)
			}
			l, err := web.Listen(ctx(t), "tcp", 80)
			if err != nil {
				t.Fatalf("Listen: %v", err)
			}
			return web, l
		},
		"listener": func(t *testing.T, _ *driver.Session, web *driver.Endpoint, l net.Listener) (*driver.Endpoint, net.Listener) {
			if err := l.Close(); err != nil {
				t.Fatal(err)
			}
			l, err := web.Listen(ctx(t), "tcp", 80)
			if err != nil {
				t.Fatalf("Listen: %v", err)
			}
			return web, l
		},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			e := newEnv(t, v1.Template_TEMPLATE_NEUTRON_DEFAULT, relay.Limits{})
			h, s := e.heldStudent("alice")
			web, db := attach(t, s, "web"), attach(t, s, "db")
			l, err := web.Listen(ctx(t), "tcp", 80)
			if err != nil {
				t.Fatal(err)
			}
			c, err := db.Dial(ctx(t), "tcp", netip.AddrPortFrom(web.Addr(), 80))
			if err != nil {
				t.Fatal(err)
			}
			h.stop()
			if err := c.Close(); err != nil {
				t.Fatal(err)
			}
			time.AfterFunc(time.Second, h.resume)
			web, again := again(t, s, web, l)
			serves(t, again, db, web)
		})
	}
}
