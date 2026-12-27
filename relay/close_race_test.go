// SPDX-License-Identifier: BSD-3-Clause

package relay_test

import (
	"errors"
	"io"
	"net"
	"net/netip"
	"sync"
	"testing"

	"github.com/go-wasmcontainers/relay/frame"
	v1 "github.com/go-wasmcontainers/relay/gen/relayv1"
	"github.com/go-wasmcontainers/relay/relay"
)

// Closing streams while they are being written to leaves the session up: the
// relay, which refuses DATA after CLOSE, sees none.
func TestCloseWhileWritingKeepsTheSession(t *testing.T) {
	e := newEnv(t, v1.Template_TEMPLATE_NEUTRON_DEFAULT, relay.Limits{})
	alice := e.student("Alice")
	web, curl := attach(t, alice, "web"), attach(t, alice, "curl")
	l, err := web.Listen(ctx(t), "tcp", 80)
	if err != nil {
		t.Fatal(err)
	}
	var wg sync.WaitGroup
	wg.Add(1)
	go func() {
		defer wg.Done()
		for {
			c, err := l.Accept()
			if err != nil {
				return
			}
			wg.Add(1)
			go func() {
				defer wg.Done()
				defer c.Close()
				io.Copy(io.Discard, c)
			}()
		}
	}()
	p := make([]byte, 3*frame.MaxPayload)
	for i := range 200 {
		c, err := curl.Dial(ctx(t), "tcp", netip.AddrPortFrom(web.Addr(), 80))
		if err != nil {
			t.Fatalf("stream %d: %v", i, err)
		}
		done := make(chan error, 1)
		writing := make(chan struct{})
		go func() {
			signal := sync.OnceFunc(func() { close(writing) })
			defer signal()
			for {
				if _, err := c.Write(p[:1+i*997%len(p)]); err != nil {
					done <- err
					return
				}
				signal()
			}
		}()
		<-writing // close while chunks are going out
		if i%2 == 0 {
			c.Close()
		} else {
			c.(interface{ CloseWrite() error }).CloseWrite()
		}
		if err := <-done; !errors.Is(err, net.ErrClosed) {
			t.Fatalf("stream %d: Write: %v", i, err)
		}
		c.Close()
	}
	if err := alice.Err(); err != nil {
		t.Fatal(err)
	}
	l.Close()
	wg.Wait()
}
