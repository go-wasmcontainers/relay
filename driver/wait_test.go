// SPDX-License-Identifier: BSD-3-Clause

package driver

import (
	"errors"
	"net"
	"os"
	"slices"
	"testing"
	"time"
)

// A wait lasts as long as messages are being written, however much longer than
// stallGrace that is.
func TestAWaitOutlastsTheGraceWhileMessagesAreWritten(t *testing.T) {
	stallAfter(t, 200*time.Millisecond)
	s := new(Session)
	done := make(chan struct{})
	go func() {
		for range 60 {
			time.Sleep(10 * time.Millisecond)
			s.written.Add(1)
		}
		close(done)
	}()
	if !s.await(done, nil) {
		t.Error("await gave up on a link that was writing")
	}
}

// Session.Close lets a CLOSE that another call still waits for go out first.
func TestSessionCloseWritesAPendingCloseFirst(t *testing.T) {
	p, s, e := newFar(t)
	c := dialPeer(t, e)
	occupy(t, p, s)
	closed := make(chan error, 1)
	go func() { closed <- c.Close() }()
	for until := time.Now().Add(promptly); len(s.queued()) != 1 && time.Now().Before(until); {
		time.Sleep(time.Millisecond)
	}
	ended := make(chan []string, 1)
	go func() {
		_ = s.Close()
		ended <- p.wire(c.(*stream).id)
	}()
	time.Sleep(50 * time.Millisecond)
	p.resume()
	if got, want := <-ended, []string{"CLOSE"}; !slices.Equal(got, want) {
		t.Errorf("sent %v by the time Session.Close returned, want %v", got, want)
	}
	<-closed
}

// A deadline set while a Write waits for the turn ends that wait.
func TestADeadlineSetOnAWaitingWriteEndsIt(t *testing.T) {
	for name, set := range map[string]func(net.Conn, time.Time) error{
		"SetDeadline":      net.Conn.SetDeadline,
		"SetWriteDeadline": net.Conn.SetWriteDeadline,
	} {
		t.Run(name, func(t *testing.T) {
			p, s, e := newFar(t)
			c := dialPeer(t, e)
			occupy(t, p, s)
			wrote := make(chan written, 1)
			go func() {
				n, err := c.Write([]byte("data"))
				wrote <- written{n, err}
			}()
			time.Sleep(20 * time.Millisecond)
			_ = set(c, time.Now().Add(100*time.Millisecond))
			if r := result(t, wrote); !errors.Is(r.err, os.ErrDeadlineExceeded) {
				t.Errorf("Write = %d, %v", r.n, r.err)
			}
		})
	}
}

// A Write waiting for another Write of its stream ends when the stream does,
// while the link is still stalled.
func TestClosingAStreamReleasesAWriteBehindAnother(t *testing.T) {
	p, s, e := newFar(t)
	c := dialPeer(t, e)
	occupy(t, p, s)
	first, second := make(chan written, 1), make(chan written, 1)
	for _, out := range []chan written{first, second} {
		go func() {
			n, err := c.Write([]byte("data"))
			out <- written{n, err}
		}()
		time.Sleep(20 * time.Millisecond)
	}
	closed := make(chan error, 1)
	go func() { closed <- c.Close() }()
	if r := result(t, second); r.n != 0 || !errors.Is(r.err, net.ErrClosed) {
		t.Errorf("the second Write = %d, %v", r.n, r.err)
	}
	p.resume()
	<-closed
	result(t, first)
}

// The timer of a write deadline goes with the last one that waited for it.
func TestNoDeadlineTimerIsLeftAfterAWait(t *testing.T) {
	p, s, e := newFar(t)
	c := dialPeer(t, e)
	st := c.(*stream)
	occupy(t, p, s)
	_ = c.SetWriteDeadline(time.Now().Add(time.Hour))
	wrote := make(chan written, 1)
	go func() {
		n, err := c.Write([]byte("data"))
		wrote <- written{n, err}
	}()
	time.Sleep(20 * time.Millisecond)
	p.resume()
	if r := result(t, wrote); r.err != nil {
		t.Fatal(r.err)
	}
	st.mu.Lock()
	defer st.mu.Unlock()
	if st.wtimer != nil {
		t.Error("the deadline's timer was left running")
	}
}

// A timer that has fired has closed expired once disarm returns: the channel is
// not handed to a new waiter and then closed under it.
func TestDisarmLetsAFiredTimerFinish(t *testing.T) {
	st := &stream{expired: make(chan struct{})}
	ch, started := st.expired, make(chan struct{})
	st.wtimer = time.AfterFunc(0, func() {
		close(started)
		time.Sleep(50 * time.Millisecond)
		close(ch)
	})
	<-started
	st.disarm()
	if !fired(ch) {
		t.Error("disarm returned before the timer had finished")
	}
}

// The end of the session releases a DETACH that waits for a CLOSE the
// transport never gives back.
func TestSessionEndReleasesAQueuedDetach(t *testing.T) {
	stallAfter(t, 100*time.Millisecond)
	p, s, e := newFar(t)
	c := dialPeer(t, e)
	p.stop()
	if err := c.Close(); err != nil {
		t.Fatal(err)
	}
	if err := e.Detach(); err != nil {
		t.Fatal(err)
	}
	if err := s.Close(); err != nil {
		t.Fatal(err)
	}
	for until := time.Now().Add(promptly); len(s.queued()) != 1; time.Sleep(time.Millisecond) {
		if time.Now().After(until) {
			t.Fatalf("%d messages queued on an ended session, want the CLOSE alone", len(s.queued()))
		}
	}
}
