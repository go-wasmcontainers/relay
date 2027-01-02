# The engine's NetworkDriver contract

What [go-wasmcontainers/engine](https://github.com/go-wasmcontainers/engine)
implements so that its containers reach a class network through the relay.
The relay side is package `driver` of this repository; the engine side is its
[`netdriver/relaynet`](https://github.com/go-wasmcontainers/engine/tree/main/netdriver/relaynet),
which the [playground](https://github.com/go-wasmcontainers/playground) also
uses in the browser. Design:
<https://go-wasmcontainers.github.io/docs/latest/design/classroom-network/>.

## The Go interface (in the engine)

```go
// Package netdriver (engine). A NetworkDriver gives containers endpoints
// on a network. The engine maps the WasmEdge socket host functions of
// wasi_snapshot_preview1 (sock_open, sock_bind, sock_listen, sock_accept via
// the listener, sock_connect, sock_recv_from, sock_send_to,
// sock_getaddrinfo, sock_shutdown, sock_getlocaladdr, sock_getpeeraddr) onto
// an Endpoint.
type NetworkDriver interface {
	// Attach gives container (a DNS label: [a-z0-9-]{1,63}) an endpoint.
	// Attaching the same name again returns the same address.
	Attach(ctx context.Context, container string) (Endpoint, error)
	Close() error
}

type Endpoint interface {
	Addr() netip.Addr
	// Listen: SOCK_STREAM bind+listen. port 0 picks an ephemeral port
	// (49152-65535); the returned listener's Addr says which.
	Listen(ctx context.Context, network string, port uint16) (net.Listener, error) // "tcp"
	// Dial: SOCK_STREAM connect, or a connected SOCK_DGRAM socket.
	Dial(ctx context.Context, network string, addr netip.AddrPort) (net.Conn, error) // "tcp", "udp"
	// ListenPacket: SOCK_DGRAM bind.
	ListenPacket(ctx context.Context, network string, port uint16) (net.PacketConn, error) // "udp"
	// Resolve: sock_getaddrinfo. Names: "<container>" (same session),
	// "<container>.<student>", "<container>.<student>.<domain>", or an IP
	// literal.
	Resolve(ctx context.Context, name string) ([]netip.Addr, error)
	Detach() error
}
```

`*driver.Endpoint` has exactly these methods (its `Listen` returns
`*driver.Listener` and `ListenPacket` `*driver.PacketConn`, which implement
`net.Listener` and `net.PacketConn`); a two-line adapter makes it the engine's
interface. `driver.Session` is one connection: `driver.DialWebSocket(ctx,
"wss://<relay>/v1/data", sessionToken, httpClient)` natively, the same call in
the browser (`GOOS=js`: the page's WebSocket does the handshake), or
`driver.Dial(ctx, transport)` over any message transport. `Session.Attach`
returns the endpoint.

`driver.DialWebSocket` does not restrict the scheme: it accepts `ws://` to any
host, and the session token and the class's traffic then cross the network in
clear. The URL is the caller's to check; use `wss://` for anything but a
loopback test.

### Errors → errno

Every refusal unwraps to a `syscall.Errno`, which the host function returns:

| relay answer | errno |
| --- | --- |
| no listener, or the firewall said no | `ECONNREFUSED` |
| no container has the address | `EHOSTUNREACH` |
| the peer went away, the rule was removed | `ECONNRESET` |
| port already bound | `EADDRINUSE` |
| a quota or a rate limit | `ENOBUFS` |
| a name that does not resolve | `*net.DNSError` with `IsNotFound` (`EAI_NONAME`) |

When the session ends, a stream that is still open fails with `ECONNRESET`. A
call made on an ended session (`Attach`, TCP `Dial`, `Listen`, `Accept`)
returns `Session.Err()`, why it ended, which need not unwrap to an errno.

### Behaviour the engine relies on

- Addresses are assigned by the relay; the engine never chooses one.
- A connect blocks until the listener's side accepts or refuses (10 s at
  most), as a TCP handshake would.
- Streams are flow-controlled end to end (64 KiB window per direction): a
  container that stops reading slows its peer, it does not fill memory.
- `Close` on a stream sends a close (the peer reads EOF); `CloseWrite`
  half-closes. Once the peer's end of stream has arrived, `Read` returns what
  is left and then EOF, even if the stream is reset afterwards.
- After `Close`, a peer in the class network that still sends, or does not end
  its side within a minute, is reset (RFC 1122, 4.2.2.13): its writes fail with
  `ECONNRESET`. It still reads everything sent before `Close` (a v0.4.10 driver
  then gets `ECONNRESET` where a newer one gets EOF).
- A connection to the outside (an address beyond `Welcome.network.cidr`) is
  never reset by `Close`: the gateway drops what it has not yet written outside
  when a stream is reset. After `Close` the driver gives the gateway no further
  credit, so the gateway reads no more from the outside than the window it has
  left. The stream ends when the outside closes only if what the outside still
  has to send before that is smaller than this remainder (the window less what
  the application had not read or not yet acknowledged); otherwise it ends at
  the gateway's idle (5 min) or lifetime (1 h) limit. It counts against the
  stream limits until it ends.
- `Close` returning does not mean the data has arrived. Data accepted by
  `Write` can still be lost if the session is lost, or, to the outside, if the
  outside resets or a gateway limit ends the stream first.
- `Close`, `Detach` and `Session.Close` wait for their messages to be written
  for as long as messages are being written, so a slow link delays them and
  loses nothing. Once none has been written for 2 to 4 seconds, the link is
  taken as stalled: a `Close` or `Detach` returns nil with its message still
  queued, later ones return at once, and `Session.Close` ends the session,
  dropping what is still unwritten.
- A `Detach`, and the `Close` of a listener or packet connection, is sent after
  the closes made before it: it does not overtake the data of a stream closed
  before it.
- An `Attach` waits, within its context, for a `Detach` of the same container
  that is still to be written, and a `Listen` or `ListenPacket` for a `Close`
  of the same endpoint, protocol and port: what is taken again is not removed
  by the earlier call. Other names do not wait.
- UDP datagrams are at most 8 KiB; a full receive queue (256 datagrams)
  drops, as a socket buffer would.
- A reconnect of the same session (page reload) keeps every address; open
  streams are reset; listeners must be re-registered (the engine re-runs its
  `Listen` calls).
- Before the session token expires (`Welcome.token_expires_unix`), call
  `JoinService.RefreshSession` and `Session.Reauth(newToken)`; no flow drops.

## The wire protocol (version 1)

One binary WebSocket message per frame, subprotocol `wctr-relay.v1`, session
token as a second offered subprotocol `bearer.<token>` (checked before the
upgrade; never in a URL):

```text
 0      1      2              6              10
 +------+------+--------------+--------------+------------------+
 | type | flags| stream id    | length       | payload          |
 | u8   | 0    | u32 BE       | u32 BE       | <= 16 KiB        |
 +------+------+--------------+--------------+------------------+
```

| type | name | direction | payload (protobuf `wasmcontainers.relay.v1`) |
| --- | --- | --- | --- |
| 1 | HELLO | client, first frame | `Hello{version: 1}` |
| 2 | WELCOME | relay | `Welcome` (session, network, limits, relay id, epoch, token expiry) |
| 3/4 | ATTACH / ATTACHED | request / reply | `Attach{container}` / `Attached{port}` |
| 5 | DETACH | client | `Detach{port_id}` |
| 6/7 | LISTEN / LISTENING | request / reply | `Listen{port_id, protocol, port}` / `Listening{port}` |
| 8 | UNLISTEN | client | `Unlisten` |
| 9 | CONNECT | client (odd id) / relay to listener (even id) | `Connect{port_id, dst_ip, dst_port}` / `Incoming{port_id, listen_port, src_ip, src_port}` |
| 10 | ACCEPT | listener / relay to caller | empty / `Accepted{src_ip, src_port}` |
| 11 | REFUSE | either | `Result` |
| 12 | DATA | either | raw bytes, within the stream's credit |
| 13 | WINDOW | either | u32 BE credit returned |
| 14 | CLOSE | either | empty |
| 15 | RESET | either | `Result` |
| 16 | DATAGRAM | either, stream 0 | `Datagram{port_id, src_port, dst_ip, dst_port, payload}` (the relay fills `src_ip`) |
| 17/18 | RESOLVE / RESOLVED | request / reply | `Resolve{name}` / `Resolved{ips}` |
| 19 | RESULT | reply to a failed request | `Result{code, message}` |
| 20 | REAUTH | client | `Hello{session_token}` |
| 21 | GOAWAY | relay, then close | `Result` |

The client allocates odd stream ids, the relay even ones; a request's stream
id is its request id. A frame that does not decode, a `DATA` beyond the
window, or a frame out of place is a protocol violation: `GOAWAY` and close.
`frame.Version` is 1; a `HELLO` with another version gets `GOAWAY`
`CODE_VERSION`.

## Tests the engine can reuse

`relay.Pipe()` and `relay.Relay.Serve` run a relay in the same process as two
engines; see `relay/relay_test.go` for the pattern (two sessions, a listener,
a dial, rules allowing and denying).
