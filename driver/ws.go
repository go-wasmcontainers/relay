// SPDX-License-Identifier: BSD-3-Clause

package driver

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"time"

	"github.com/coder/websocket"

	"github.com/go-wasmcontainers/relay/frame"
	"github.com/go-wasmcontainers/relay/internal/scrub"
)

// DialWebSocket opens a session at url (wss://relay.example/v1/data) with a
// session token. The token travels as a WebSocket subprotocol, so it is
// checked before the upgrade and never appears in a URL. hc may be nil (in a
// browser, js/wasm, the browser's WebSocket is used and hc is ignored).
//
// url may be wss:// or https://, and also ws:// or http:// to any host, not
// only loopback: the token then crosses the network in clear. A caller that
// takes url from somewhere it does not trust checks the scheme itself.
//
// The server can echo what it was sent. The errors returned here and by the
// session have the tokens it was given replaced, control characters removed
// and their length bounded.
//
// No redirect is followed, so the token goes to url and nowhere else: the
// dial fails on any 3xx. hc is used through a copy whose CheckRedirect is
// replaced; hc's own CheckRedirect is never called, and hc is not modified. A
// Transport in hc that follows redirects or re-sends requests on its own is
// outside this guarantee.
func DialWebSocket(ctx context.Context, url, token string, hc *http.Client) (_ *Session, err error) {
	// Here, so that every way out is covered.
	defer func() { err = scrubError(err, []string{token}) }()
	c, resp, err := websocket.Dial(ctx, url, dialOptions(hc, []string{frame.Subprotocol, frame.BearerPrefix + token}))
	// In a browser resp is nil: the browser fails the redirect itself.
	if resp != nil && resp.StatusCode/100 == 3 {
		return nil, redirectError(resp.StatusCode)
	}
	if err != nil {
		return nil, err
	}
	if c.Subprotocol() != frame.Subprotocol {
		c.CloseNow()
		return nil, errors.New("relay did not accept subprotocol " + frame.Subprotocol)
	}
	c.SetReadLimit(frame.MaxFrame)
	s, err := Dial(ctx, &wsTransport{c: c, token: token})
	if err != nil {
		return nil, scrub.Error(err, token)
	}
	return s, nil
}

// redirectError is a handshake answered with a 3xx. It does not name the
// target, which the server chose and may have built from what it was sent.
type redirectError int

func (e redirectError) Error() string {
	return fmt.Sprintf("failed to WebSocket dial: the server answered with a redirect (%d); redirects are refused, use the final address", int(e))
}

func (redirectError) Is(target error) bool { return target == websocket.ErrBadStatus }

type wsTransport struct {
	c     *websocket.Conn
	token string // sent in the handshake
}

func (t *wsTransport) sent() string { return t.token }

func (t *wsTransport) ReadMessage(ctx context.Context) ([]byte, error) {
	typ, b, err := t.c.Read(ctx)
	if err != nil {
		return nil, err
	}
	if typ != websocket.MessageBinary {
		return nil, errors.New("text message on the data channel")
	}
	return b, nil
}

func (t *wsTransport) WriteMessage(ctx context.Context, b []byte) error {
	ctx, cancel := context.WithTimeout(ctx, 30*time.Second)
	defer cancel()
	return t.c.Write(ctx, websocket.MessageBinary, b)
}

func (t *wsTransport) Close(reason string) error {
	if len(reason) > 120 {
		reason = reason[:120]
	}
	return t.c.Close(websocket.StatusNormalClosure, reason)
}
