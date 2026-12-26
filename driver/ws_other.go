// SPDX-License-Identifier: BSD-3-Clause

//go:build !js

package driver

import (
	"net/http"

	"github.com/coder/websocket"
)

func dialOptions(hc *http.Client, protos []string) *websocket.DialOptions {
	if hc == nil {
		hc = http.DefaultClient
	}
	// A copy: the caller's client is not modified.
	c := *hc
	c.CheckRedirect = refuseRedirect
	return &websocket.DialOptions{HTTPClient: &c, Subprotocols: protos}
}

// refuseRedirect makes the client hand the 3xx back, which the handshake then
// rejects. The token is in Sec-WebSocket-Protocol, which net/http copies to
// wherever Location points: another host, or plain http. It replaces the
// caller's CheckRedirect rather than consulting it, so that nothing the caller
// installed for its other requests can allow one here.
func refuseRedirect(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
