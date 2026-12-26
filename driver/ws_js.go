// SPDX-License-Identifier: BSD-3-Clause

//go:build js

package driver

import (
	"net/http"

	"github.com/coder/websocket"
)

// In a browser the page's WebSocket does the handshake: no HTTP client. It
// follows no redirect: the WebSockets Standard (§2.2, "establish a WebSocket
// connection") creates the request with redirect mode "error".
func dialOptions(_ *http.Client, protos []string) *websocket.DialOptions {
	return &websocket.DialOptions{Subprotocols: protos}
}
