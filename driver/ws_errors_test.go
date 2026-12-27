// SPDX-License-Identifier: BSD-3-Clause

//go:build !js

package driver_test

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"syscall"
	"testing"
	"time"
	"unicode"

	"github.com/coder/websocket"
	"google.golang.org/protobuf/proto"

	"github.com/go-wasmcontainers/relay/driver"
	"github.com/go-wasmcontainers/relay/frame"
	v1 "github.com/go-wasmcontainers/relay/gen/relayv1"
)

// printable fails if msg holds what a log or a terminal must not get from a
// server: the credential, a control character, or no end of text.
func printable(t *testing.T, msg string, creds ...string) {
	t.Helper()
	for _, c := range creds {
		if strings.Contains(msg, c) {
			t.Errorf("error carries the token: %q", msg)
		}
	}
	if strings.IndexFunc(msg, func(r rune) bool { return !unicode.IsPrint(r) }) >= 0 {
		t.Errorf("error carries control characters: %q", msg)
	}
	if len(msg) > 1100 {
		t.Errorf("error is %d bytes long", len(msg))
	}
}

// rawUpgrade answers the handshake with the status and headers given.
func rawUpgrade(status int, header map[string]string) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		for k, v := range header {
			w.Header().Set(k, v)
		}
		w.WriteHeader(status)
	})
}

func TestDialWebSocketErrorsDoNotEchoTheToken(t *testing.T) {
	long := strings.Repeat("x", 4000)
	echo := "%zz " + secret + " " + long
	for name, h := range map[string]http.Handler{
		"unparsable Location": rawUpgrade(http.StatusTemporaryRedirect, map[string]string{"Location": "http://[" + echo}),
		"bad Connection":      rawUpgrade(http.StatusSwitchingProtocols, map[string]string{"Connection": echo, "Upgrade": "websocket"}),
		"bad Upgrade":         rawUpgrade(http.StatusSwitchingProtocols, map[string]string{"Connection": "Upgrade", "Upgrade": echo}),
	} {
		t.Run(name, func(t *testing.T) {
			front := httptest.NewServer(h)
			defer front.Close()
			ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
			defer cancel()
			sess, err := driver.DialWebSocket(ctx, front.URL, secret, nil)
			if err == nil {
				sess.Close()
				t.Fatal("dial succeeded")
			}
			printable(t, err.Error(), secret)
		})
	}
}

// fakeRelay accepts the session, then lets play answer.
func fakeRelay(t *testing.T, play func(ctx context.Context, send func(frame.Type, uint32, proto.Message), recv func() frame.Frame, c *websocket.Conn)) string {
	t.Helper()
	front := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		c, err := websocket.Accept(w, r, &websocket.AcceptOptions{Subprotocols: []string{frame.Subprotocol}})
		if err != nil {
			return
		}
		defer c.CloseNow()
		ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
		defer cancel()
		send := func(typ frame.Type, id uint32, m proto.Message) {
			p, _ := proto.Marshal(m)
			b, _ := frame.Encode(frame.Frame{Type: typ, Stream: id, Payload: p})
			_ = c.Write(ctx, websocket.MessageBinary, b)
		}
		recv := func() frame.Frame {
			_, b, err := c.Read(ctx)
			if err != nil {
				return frame.Frame{}
			}
			f, _ := frame.Decode(b)
			return f
		}
		recv() // HELLO
		play(ctx, send, recv, c)
	}))
	t.Cleanup(front.Close)
	return front.URL
}

func refusal(echo string) *v1.Result {
	return &v1.Result{Code: v1.Code_CODE_REFUSED, Message: "no\x1b[2J\r\n" + echo + strings.Repeat("y", 4000)}
}

// cleanRefusal fails unless err is still a *driver.Error, for errors.As, and
// its message is as clean as its text.
func cleanRefusal(t *testing.T, err error, creds ...string) {
	t.Helper()
	var e *driver.Error
	if !errors.As(err, &e) || e.Code != v1.Code_CODE_REFUSED {
		t.Errorf("not a refusal any more: %T %v", err, err)
		return
	}
	printable(t, e.Msg, creds...)
}

func TestSessionErrorsDoNotEchoTheToken(t *testing.T) {
	const fresh = "v1.the-token-given-to-reauth"
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()

	t.Run("refused at HELLO", func(t *testing.T) {
		url := fakeRelay(t, func(_ context.Context, send func(frame.Type, uint32, proto.Message), recv func() frame.Frame, _ *websocket.Conn) {
			send(frame.TypeGoAway, 0, refusal(secret))
			recv()
		})
		_, err := driver.DialWebSocket(ctx, url, secret, nil)
		if err == nil {
			t.Fatal("dial succeeded")
		}
		printable(t, err.Error(), secret)
		if errors.Unwrap(err) != nil {
			t.Error("the removed text can be unwrapped")
		}
	})

	welcome := func(send func(frame.Type, uint32, proto.Message)) {
		send(frame.TypeWelcome, 0, &v1.Welcome{})
	}

	t.Run("request refused, then GOAWAY, after Reauth", func(t *testing.T) {
		url := fakeRelay(t, func(_ context.Context, send func(frame.Type, uint32, proto.Message), recv func() frame.Frame, _ *websocket.Conn) {
			welcome(send)
			recv() // REAUTH
			f := recv()
			send(frame.TypeResult, f.Stream, refusal(secret+" "+fresh))
			recv() // the second request
			send(frame.TypeGoAway, 0, refusal(secret+" "+fresh))
			recv()
		})
		s, err := driver.DialWebSocket(ctx, url, secret, nil)
		if err != nil {
			t.Fatal(err)
		}
		defer s.Close()
		if err := s.Reauth(fresh); err != nil {
			t.Fatal(err)
		}
		_, err = s.Attach(ctx, "c")
		if err == nil {
			t.Fatal("attach succeeded")
		}
		if !errors.Is(err, syscall.ECONNREFUSED) {
			t.Errorf("errno lost: %v", err)
		}
		cleanRefusal(t, err, secret, fresh)
		printable(t, err.Error(), secret, fresh)
		_, err = s.Attach(ctx, "d")
		if err == nil {
			t.Fatal("attach succeeded")
		}
		printable(t, err.Error(), secret, fresh)
		<-s.Done()
		cleanRefusal(t, s.Err(), secret, fresh)
		printable(t, s.Err().Error(), secret, fresh)
		printable(t, s.GoAway().GetMessage(), secret, fresh)
	})

	t.Run("close reason", func(t *testing.T) {
		url := fakeRelay(t, func(_ context.Context, send func(frame.Type, uint32, proto.Message), _ func() frame.Frame, c *websocket.Conn) {
			welcome(send)
			c.Close(websocket.StatusPolicyViolation, "no\x1b[2J "+secret)
		})
		s, err := driver.DialWebSocket(ctx, url, secret, nil)
		if err != nil {
			t.Fatal(err)
		}
		defer s.Close()
		<-s.Done()
		printable(t, s.Err().Error(), secret)
	})
}
