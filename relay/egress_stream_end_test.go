// SPDX-License-Identifier: BSD-3-Clause

package relay_test

import (
	"bytes"
	"crypto/tls"
	"io"
	"testing"
	"time"
	_ "unsafe" // for go:linkname

	"github.com/go-wasmcontainers/relay/relay"
)

// driverLinger is the driver's minute, shortened here so that a slow outside
// server outlasts it in a fraction of a second.
//
//go:linkname driverLinger github.com/go-wasmcontainers/relay/driver.lingerTimeout
var driverLinger time.Duration

func shortLinger(t *testing.T) {
	was := driverLinger
	driverLinger = 50 * time.Millisecond
	t.Cleanup(func() { driverLinger = was })
}

// Everything Write accepted before Close reaches the outside server, however
// late it reads and whatever it says to a guest that no longer listens.
func TestEgressCloseDeliversAcceptedData(t *testing.T) {
	const size = 48 << 10
	const stall = 500 * time.Millisecond // ten lingers
	type got struct {
		n   int64
		err error
	}
	drain := func(tc *tls.Conn) (int64, error) { return io.Copy(io.Discard, tc) }
	for name, c := range map[string]struct {
		tickets bool
		serve   func(tc *tls.Conn) (int64, error)
	}{
		"stalled, silent server": {serve: func(tc *tls.Conn) (int64, error) {
			time.Sleep(stall)
			return drain(tc)
		}},
		"slow, silent server": {serve: func(tc *tls.Conn) (n int64, err error) {
			b := make([]byte, 2048)
			for err == nil {
				time.Sleep(stall / 20)
				var k int
				k, err = tc.Read(b)
				n += int64(k)
			}
			if err == io.EOF {
				err = nil
			}
			return n, err
		}},
		"greeting unread at Close": {serve: func(tc *tls.Conn) (int64, error) {
			tc.Write([]byte("220 hello"))
			time.Sleep(stall)
			return drain(tc)
		}},
		"session ticket unread at Close": {tickets: true, serve: func(tc *tls.Conn) (int64, error) {
			time.Sleep(stall)
			return drain(tc)
		}},
		"server writes after Close": {serve: func(tc *tls.Conn) (int64, error) {
			time.Sleep(stall / 2)
			tc.Write([]byte("426 slow down"))
			time.Sleep(stall / 2)
			return drain(tc)
		}},
	} {
		t.Run(name, func(t *testing.T) {
			shortLinger(t)
			x := newEgEnv(t, relay.EgressLimits{})
			x.small.Store(true)
			res := make(chan got, 1)
			serve := func(tc *tls.Conn) {
				n, err := c.serve(tc)
				res <- got{n, err}
			}
			x.serve.Store(&serve)
			_, ep := x.person("ann")
			resolve(t, ep, "api.example.org")
			raw, err := dialRaw(t, ep, apiIP, 443)
			if err != nil {
				t.Fatal(err)
			}
			cfg := &tls.Config{ServerName: "api.example.org", InsecureSkipVerify: true}
			if c.tickets {
				cfg.ClientSessionCache = tls.NewLRUClientSessionCache(1)
			}
			tc := tls.Client(raw, cfg)
			tc.SetDeadline(time.Now().Add(10 * time.Second))
			if _, err := tc.Write(bytes.Repeat([]byte("x"), size)); err != nil {
				t.Fatal(err)
			}
			if err := tc.Close(); err != nil {
				t.Fatal(err)
			}
			select {
			case r := <-res:
				if r.n != size || r.err != nil {
					t.Errorf("the outside got %d of %d bytes, %v", r.n, size, r.err)
				}
			case <-time.After(20 * time.Second):
				t.Fatal("the outside server never saw the end")
			}
			eventually(t, "the stream is released", func() bool { return x.state().Counters.ActiveStreams == 0 })
		})
	}
}

// An outside server that never stops writing to a closed stream runs out of
// window, and the gateway's idle limit then ends the stream.
func TestEgressClosedStreamIsStillBounded(t *testing.T) {
	shortLinger(t)
	x := newEgEnv(t, relay.EgressLimits{Idle: 300 * time.Millisecond})
	serve := func(tc *tls.Conn) {
		for {
			if _, err := tc.Write(make([]byte, 4096)); err != nil {
				return
			}
		}
	}
	x.serve.Store(&serve)
	_, ep := x.person("ann")
	resolve(t, ep, "api.example.org")
	c, err := dialTLS(t, ep, apiIP, "api.example.org")
	if err != nil {
		t.Fatal(err)
	}
	c.Close()
	eventually(t, "the stream is released", func() bool { return x.state().Counters.ActiveStreams == 0 })
}
