// SPDX-License-Identifier: BSD-3-Clause

package relay_test

import (
	"errors"
	"io"
	"math/rand/v2"
	"net"
	"net/netip"
	"os"
	"sync"
	"syscall"
	"testing"
	"time"

	"github.com/go-wasmcontainers/relay/driver"
	v1 "github.com/go-wasmcontainers/relay/gen/relayv1"
	"github.com/go-wasmcontainers/relay/relay"
)

type halfCloser interface{ CloseWrite() error }

// pair returns a connected client and server, on two sessions, and a way to
// connect them again.
func pair(t *testing.T) (client, server net.Conn, bob *driver.Session, again func() (client, server net.Conn)) {
	t.Helper()
	e := newEnv(t, v1.Template_TEMPLATE_NEUTRON_DEFAULT, relay.Limits{})
	alice := e.student("Alice")
	bob = e.student("Alice")
	curl := attach(t, alice, "curl")
	srv := attach(t, bob, "srv")
	l, err := srv.Listen(ctx(t), "tcp", 80)
	if err != nil {
		t.Fatal(err)
	}
	again = func() (client, server net.Conn) {
		client, err := curl.Dial(ctx(t), "tcp", netip.AddrPortFrom(srv.Addr(), 80))
		if err != nil {
			t.Fatal(err)
		}
		server, err = l.Accept()
		if err != nil {
			t.Fatal(err)
		}
		_ = client.SetDeadline(time.Now().Add(20 * time.Second))
		return client, server
	}
	client, server = again()
	return client, server, bob, again
}

// writeUntilError writes until the stream refuses.
func writeUntilError(c net.Conn) error {
	p := make([]byte, 4096)
	for {
		if _, err := c.Write(p); err != nil {
			return err
		}
	}
}

func TestEndOfStreamSurvivesALaterReset(t *testing.T) {
	client, server, bob, again := pair(t)
	marker, markerServer := again()
	if _, err := io.WriteString(server, "the whole answer"); err != nil {
		t.Fatal(err)
	}
	if err := server.(halfCloser).CloseWrite(); err != nil {
		t.Fatal(err)
	}
	// Frames from one session reach the other in order: once the marker is
	// read, so is the end of the first stream, before the server's session goes.
	if _, err := io.WriteString(markerServer, "x"); err != nil {
		t.Fatal(err)
	}
	if _, err := io.ReadFull(marker, make([]byte, 1)); err != nil {
		t.Fatal(err)
	}
	bob.Close()
	if err := writeUntilError(client); !errors.Is(err, syscall.ECONNRESET) {
		t.Fatalf("Write: %v", err)
	}
	got, err := io.ReadAll(client)
	if err != nil || string(got) != "the whole answer" {
		t.Fatalf("read %q, %v", got, err)
	}
}

func TestResetBeforeEndOfStreamIsAnError(t *testing.T) {
	client, _, bob, _ := pair(t)
	bob.Close()
	if _, err := io.ReadAll(client); !errors.Is(err, syscall.ECONNRESET) {
		t.Fatalf("Read: %v", err)
	}
}

func TestCloseAfterCloseWriteEndsARead(t *testing.T) {
	client, _, _, _ := pair(t)
	if err := client.(halfCloser).CloseWrite(); err != nil {
		t.Fatal(err)
	}
	_ = client.SetDeadline(time.Time{})
	done := make(chan error, 1)
	go func() {
		_, err := client.Read(make([]byte, 1))
		done <- err
	}()
	time.Sleep(50 * time.Millisecond) // let Read block
	client.Close()
	select {
	case err := <-done:
		if !errors.Is(err, net.ErrClosed) {
			t.Fatalf("Read: %v", err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("Read did not return")
	}
}

func TestPeerWritingToAClosedStreamIsReset(t *testing.T) {
	for _, when := range []string{"data after Close", "data before Close"} {
		t.Run(when, func(t *testing.T) {
			client, server, _, _ := pair(t)
			if _, err := io.WriteString(server, "bye"); err != nil {
				t.Fatal(err)
			}
			if when == "data before Close" {
				if _, err := io.WriteString(client, "unread"); err != nil {
					t.Fatal(err)
				}
				time.Sleep(50 * time.Millisecond)
				server.Close()
			} else {
				server.Close()
			}
			_ = client.SetDeadline(time.Now().Add(5 * time.Second))
			if err := writeUntilError(client); !errors.Is(err, syscall.ECONNRESET) {
				t.Fatalf("Write: %v", err)
			}
			// What the server accepted before closing still arrives, then EOF.
			got, err := io.ReadAll(client)
			if err != nil || string(got) != "bye" {
				t.Fatalf("read %q, %v", got, err)
			}
		})
	}
}

// Streams closed in either order, half or whole, under a peer that keeps
// writing, all return to the relay.
func TestHalfClosedStreamsAreReleased(t *testing.T) {
	const limit, rounds = 4, 100
	e := newEnv(t, v1.Template_TEMPLATE_NEUTRON_DEFAULT, relay.Limits{MaxStreams: limit})
	alice := e.student("Alice")
	web, curl := attach(t, alice, "web"), attach(t, alice, "curl")
	l, err := web.Listen(ctx(t), "tcp", 80)
	if err != nil {
		t.Fatal(err)
	}
	var wg sync.WaitGroup
	// Nothing may be left waiting until its deadline.
	ended := func(err error) {
		if errors.Is(err, os.ErrDeadlineExceeded) {
			t.Error("a stream stayed blocked")
		}
	}
	// end closes c in a random way while it may still be writing.
	end := func(c net.Conn) {
		defer wg.Done()
		_ = c.SetDeadline(time.Now().Add(20 * time.Second))
		written := make(chan struct{})
		go func() {
			defer close(written)
			if rand.IntN(2) == 0 {
				ended(writeUntilError(c))
			}
		}()
		switch rand.IntN(3) {
		case 0:
		case 1:
			_ = c.(halfCloser).CloseWrite()
			_, err := io.CopyN(io.Discard, c, int64(1+rand.IntN(1<<10)))
			ended(err)
		default:
			_, err := io.ReadFull(c, make([]byte, 1+rand.IntN(1<<10)))
			ended(err)
		}
		c.Close()
		<-written
	}
	dial := func() (client, server net.Conn) {
		for until := time.Now().Add(10 * time.Second); ; time.Sleep(time.Millisecond) {
			client, err := curl.Dial(ctx(t), "tcp", netip.AddrPortFrom(web.Addr(), 80))
			if err == nil {
				server, err := l.Accept()
				if err != nil {
					t.Fatal(err)
				}
				return client, server
			}
			if time.Now().After(until) {
				t.Fatalf("Dial: %v", err)
			}
		}
	}
	for range rounds {
		c, s := dial()
		// One side always closes whole and at once: the other then either
		// ends by itself or is reset by what it writes.
		wg.Add(2)
		go end(c)
		go func() {
			defer wg.Done()
			_ = s.SetDeadline(time.Now().Add(20 * time.Second))
			// Something for the client to read before it closes.
			_, _ = s.Write(make([]byte, 2<<10))
			if rand.IntN(2) == 0 {
				ended(writeUntilError(s))
			} else {
				_, err := io.Copy(io.Discard, s)
				ended(err)
			}
			s.Close()
		}()
		wg.Wait()
		if t.Failed() {
			// Every further round would wait out the same deadline.
			t.FailNow()
		}
	}
	// Every slot is free again: both ends are on one session, so a
	// connection takes two.
	var open []net.Conn
	for range limit / 2 {
		c, s := dial()
		open = append(open, c, s)
	}
	for _, c := range open {
		c.Close()
	}
	if err := alice.Err(); err != nil {
		t.Fatal(err)
	}
}
