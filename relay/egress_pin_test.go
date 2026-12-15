// SPDX-License-Identifier: BSD-3-Clause

package relay_test

import (
	"errors"
	"io"
	"syscall"
	"testing"
	"time"

	"google.golang.org/protobuf/proto"

	"github.com/go-wasmcontainers/relay/driver"
	"github.com/go-wasmcontainers/relay/egress"
	v1 "github.com/go-wasmcontainers/relay/gen/relayv1"
	"github.com/go-wasmcontainers/relay/relay"
)

// A pin lives PinTTL from the lookup, and only an ACCEPTED connect extends it
// (#20). The relay's clock is moved, so the test holds the very line of
// connectEgress that renews: without e.gw.Renew an accepted connect would not
// keep the pin, and renewing before the checks would let a refused one.
func TestEgressPinRenewedOnlyByAcceptedConnect(t *testing.T) {
	if egress.PinTTL != 5*time.Minute {
		t.Fatalf("the test's schedule assumes a 5 minute pin, got %v", egress.PinTTL)
	}
	big := relay.EgressLimits{ConnectsPerSecond: 1e6, ConnectBurst: 1e6}

	t.Run("accepted connect keeps the pin alive past PinTTL", func(t *testing.T) {
		x := newEgEnv(t, big)
		_, ep := x.person("ann")
		resolve(t, ep, "api.example.org")
		x.advance(4 * time.Minute)
		c, err := dialRaw(t, ep, apiIP, 443)
		if err != nil {
			t.Fatalf("connect within the TTL: %v", err)
		}
		c.Close()
		x.advance(4 * time.Minute) // 8 minutes after the lookup, 4 after the use
		c, err = dialRaw(t, ep, apiIP, 443)
		if err != nil {
			t.Fatalf("the accepted connect did not extend the pin: %v", err)
		}
		c.Close()
	})

	// refusedThenExpired: a connect refused at minute 4 must not extend the
	// pin, so at minute 6 the address is no longer pinned.
	refusedThenExpired := func(t *testing.T, x *egEnv, ep *driver.Endpoint, refuse func(t *testing.T) (undo func())) {
		resolve(t, ep, "api.example.org")
		x.advance(4 * time.Minute)
		undo := refuse(t)
		x.advance(2 * time.Minute)
		undo()
		eventually(t, "the pin expired: the address is refused as unpinned", func() bool {
			c, err := dialRaw(t, ep, apiIP, 443)
			if err == nil {
				c.Close()
				t.Fatal("a refused connect extended the pin: the address is still pinned after PinTTL")
			}
			if errors.Is(err, syscall.ENOBUFS) {
				return false // still limited: wait for the slot to free, then judge
			}
			wantErrno(t, err, syscall.ECONNREFUSED)
			return true
		})
	}

	t.Run("a connect refused on its port does not renew", func(t *testing.T) {
		x := newEgEnv(t, big)
		_, ep := x.person("ann")
		refusedThenExpired(t, x, ep, func(t *testing.T) func() {
			_, err := dialRaw(t, ep, apiIP, 80)
			wantErrno(t, err, syscall.ECONNREFUSED)
			return func() {}
		})
	})

	t.Run("a connect refused by a limit does not renew", func(t *testing.T) {
		lim := big
		lim.StreamsPerSession = 1
		x := newEgEnv(t, lim)
		_, ep := x.person("ann")
		resolve(t, ep, "api.example.org")
		held, err := dialRaw(t, ep, apiIP, 443)
		if err != nil {
			t.Fatal(err)
		}
		x.advance(4 * time.Minute)
		_, err = dialRaw(t, ep, apiIP, 443)
		wantErrno(t, err, syscall.ENOBUFS)
		x.advance(2 * time.Minute)
		held.Close()
		eventually(t, "the pin expired: the address is refused as unpinned", func() bool {
			c, err := dialRaw(t, ep, apiIP, 443)
			if err == nil {
				c.Close()
				t.Fatal("a limited connect extended the pin: the address is still pinned after PinTTL")
			}
			if errors.Is(err, syscall.ENOBUFS) {
				return false
			}
			wantErrno(t, err, syscall.ECONNREFUSED)
			return true
		})
	})

	t.Run("a connect refused by the firewall does not renew", func(t *testing.T) {
		x := newEgEnv(t, big)
		_, ep := x.person("ann")
		refusedThenExpired(t, x, ep, func(t *testing.T) func() {
			type saved struct {
				group string
				rule  *v1.SecurityGroupRule
			}
			var all []saved
			gs, err := x.r.ListSecurityGroups(x.class.Id)
			if err != nil {
				t.Fatal(err)
			}
			for _, g := range gs {
				for _, r := range g.Rules {
					cp := proto.Clone(r).(*v1.SecurityGroupRule)
					cp.Id = ""
					all = append(all, saved{g.Id, cp})
					if err := x.r.DeleteRule(x.class.Id, r.Id); err != nil {
						t.Fatal(err)
					}
				}
			}
			if len(all) == 0 {
				t.Fatal("the test did not empty the policy")
			}
			_, err = dialRaw(t, ep, apiIP, 443)
			wantErrno(t, err, syscall.ECONNREFUSED)
			return func() {
				for _, s := range all {
					if _, err := x.r.CreateRule(x.class.Id, s.group, s.rule); err != nil {
						t.Fatal(err)
					}
				}
			}
		})
	})
}

// The limit refusals of connectEgress (per destination across the class, bytes
// per day) sit after the pin check and before the renewal too.
func TestEgressPinNotRenewedByOtherLimitRefusals(t *testing.T) {
	unpinned := func(t *testing.T, err error) {
		t.Helper()
		if err == nil {
			t.Fatal("a limited connect extended the pin: the address is still pinned after PinTTL")
		}
		wantErrno(t, err, syscall.ECONNREFUSED)
	}
	t.Run("destination across the class", func(t *testing.T) {
		x := newEgEnv(t, relay.EgressLimits{StreamsPerDestination: 1, ConnectsPerSecond: 1e6, ConnectBurst: 1e6})
		_, ann := x.person("ann")
		_, bob := x.person("bob")
		resolve(t, ann, "api.example.org")
		resolve(t, bob, "api.example.org")
		held, err := dialRaw(t, ann, apiIP, 443)
		if err != nil {
			t.Fatal(err)
		}
		defer held.Close()
		x.advance(4 * time.Minute)
		_, err = dialRaw(t, bob, apiIP, 443)
		wantErrno(t, err, syscall.ENOBUFS)
		x.advance(2 * time.Minute)
		_, err = dialRaw(t, bob, apiIP, 443)
		unpinned(t, err)
	})
	t.Run("bytes per day", func(t *testing.T) {
		x := newEgEnv(t, relay.EgressLimits{SessionBytesPerDay: 6000, ConnectsPerSecond: 1e6, ConnectBurst: 1e6})
		_, ep := x.person("ann")
		resolve(t, ep, "api.example.org")
		c, err := dialTLS(t, ep, apiIP, "api.example.org")
		if err != nil {
			t.Fatal(err)
		}
		c.SetDeadline(time.Now().Add(5 * time.Second))
		chunk := make([]byte, 1000)
		for i := 0; i < 40; i++ {
			if _, err := c.Write(chunk); err != nil {
				break
			}
			if _, err := io.ReadFull(c, chunk); err != nil {
				break
			}
		}
		x.advance(4 * time.Minute)
		_, err = dialRaw(t, ep, apiIP, 443)
		wantErrno(t, err, syscall.ENOBUFS)
		x.advance(2 * time.Minute)
		_, err = dialRaw(t, ep, apiIP, 443)
		unpinned(t, err)
	})
}
