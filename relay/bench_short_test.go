// SPDX-License-Identifier: BSD-3-Clause

package relay_test

import (
	"context"
	"io"
	"net"
	"net/netip"
	"testing"

	v1 "github.com/go-wasmcontainers/relay/gen/relayv1"
)

// BenchmarkShortConnection: dial, send one byte, close both ends.
func BenchmarkShortConnection(b *testing.B) {
	e := newEnv(b, v1.Template_TEMPLATE_NEUTRON_DEFAULT, unlimited)
	alice, bob := e.student("Alice"), e.student("Bob")
	ctx := context.Background()
	srv, _ := alice.Attach(ctx, "srv")
	cli, _ := bob.Attach(ctx, "cli")
	l, err := srv.Listen(ctx, "tcp", 9)
	if err != nil {
		b.Fatal(err)
	}
	done := make(chan struct{})
	go func() {
		for {
			c, err := l.Accept()
			if err != nil {
				return
			}
			io.Copy(io.Discard, c)
			c.Close()
			done <- struct{}{}
		}
	}()
	addr := netip.AddrPortFrom(srv.Addr(), 9)
	one := []byte{1}
	b.ReportAllocs()
	for b.Loop() {
		c, err := cli.Dial(ctx, "tcp", addr)
		if err != nil {
			b.Fatal(err)
		}
		c.Write(one)
		c.(interface{ CloseWrite() error }).CloseWrite()
		c.(net.Conn).Close()
		<-done
	}
}
