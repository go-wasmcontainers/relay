// SPDX-License-Identifier: BSD-3-Clause

package driver

import (
	"context"
	"errors"
	"io"
	"net"
	"net/netip"
	"os"
	"sync"
	"sync/atomic"
	"syscall"
	"time"

	"google.golang.org/protobuf/proto"

	"github.com/go-wasmcontainers/relay/frame"
	v1 "github.com/go-wasmcontainers/relay/gen/relayv1"
	"github.com/go-wasmcontainers/relay/internal/scrub"
)

// stream is one TCP-like connection through the relay. It implements
// net.Conn. Flow control: the peer may send at most the window the relay
// announced before this side returns credit, which it does as the
// application reads.
type stream struct {
	s        *Session
	id       uint32
	local    netip.AddrPort
	remote   netip.AddrPort
	window   int64
	accepted chan error // the CONNECT's answer, for a dialled stream

	// sending orders DATA against CLOSE: it is held from the last look at
	// closedLocal until the chunk is written, and while CLOSE is written, so
	// that no DATA follows CLOSE. A turn (see turn.go), taken before mu, or
	// without waiting while mu is held; never by the read loop.
	sending chan struct{}

	mu          sync.Mutex
	notify      chan struct{} // closed and replaced on every state change
	buf         [][]byte
	unacked     int64 // bytes read by the application, not yet credited back
	credit      int64 // bytes we may still send
	peerEOF     bool
	closedLocal bool // the write side is closed: CLOSE is sent or being sent
	err         error
	rdl, wdl    time.Time

	// What may end a wait for a turn to write (see turn).
	ended   chan struct{} // closes when the stream ends, once asked for
	waiting int           // how many are in such a wait
	expired chan struct{} // closes at wdl, while any are
	wtimer  *time.Timer

	// How a closed stream ends while the peer's side is still open (see
	// settle).
	closed    bool // Close: nothing more is read here
	sentClose bool // CLOSE is written, so RESET may follow
	lost      bool // the peer's data was discarded unread
	over      bool // RESET was sent or received
	linger    *time.Timer
	outside   bool // dialled beyond the class network, through the gateway
}

// lingerTimeout is how long a closed stream waits for a silent peer to end its
// side before resetting it, as TCP stacks bound FIN-WAIT-2.
var lingerTimeout = time.Minute

func newStream(s *Session, id uint32) *stream {
	w := int64(s.welcome.GetLimits().GetStreamWindow())
	if w == 0 {
		w = 64 << 10
	}
	return &stream{s: s, id: id, window: w, credit: w, notify: make(chan struct{}), accepted: make(chan error, 1), sending: make(chan struct{}, 1)}
}

func (st *stream) wake() {
	close(st.notify)
	st.notify = make(chan struct{})
	if st.ended != nil && (st.err != nil || st.closedLocal) {
		close(st.ended)
		st.ended = nil
	}
}

func (st *stream) onFrame(f frame.Frame) {
	switch f.Type {
	case frame.TypeAccept:
		var m v1.Accepted
		if proto.Unmarshal(f.Payload, &m) == nil {
			if a, err := netip.ParseAddr(m.SrcIp); err == nil {
				st.mu.Lock()
				// Set once: LocalAddr reads it without the lock.
				if !st.local.IsValid() {
					st.local = netip.AddrPortFrom(a, uint16(m.SrcPort))
				}
				st.mu.Unlock()
			}
		}
		// One outcome is kept. The read loop never waits for another: the
		// stream may have been reset meanwhile, or the ACCEPT be a repeat.
		select {
		case st.accepted <- nil:
		default:
		}
	case frame.TypeRefuse:
		var r v1.Result
		_ = proto.Unmarshal(f.Payload, &r)
		r.Message = scrub.String(r.Message, st.s.sentSecrets()...)
		err := resultError(&r)
		st.forget()
		select {
		case st.accepted <- err:
		default:
		}
		st.fail(err)
	case frame.TypeData:
		st.mu.Lock()
		if st.closed {
			// Nobody will read it: drop it and tell the peer.
			st.lost = true
			st.mu.Unlock()
			st.settle()
			return
		}
		st.buf = append(st.buf, f.Payload)
		st.wake()
		st.mu.Unlock()
	case frame.TypeWindow:
		if k, err := frame.ParseCredit(f.Payload); err == nil {
			st.mu.Lock()
			st.credit += int64(k)
			st.wake()
			st.mu.Unlock()
		}
	case frame.TypeClose:
		st.mu.Lock()
		st.peerEOF = true
		st.stopLinger()
		st.wake()
		done := st.closedLocal
		st.mu.Unlock()
		if done {
			st.forget()
		}
	case frame.TypeReset:
		st.mu.Lock()
		st.over = true
		st.stopLinger()
		st.mu.Unlock()
		st.forget()
		st.reset(syscall.ECONNRESET)
	}
}

func (st *stream) fail(err error) {
	st.mu.Lock()
	if st.err == nil {
		st.err = err
	}
	st.wake()
	st.mu.Unlock()
}

func (st *stream) reset(errno syscall.Errno) {
	st.fail(&net.OpError{Op: "read", Net: "tcp", Err: os.NewSyscallError("relay", errno)})
	select {
	case st.accepted <- &Error{Code: v1.Code_CODE_RESET, Msg: "reset", Errno: errno}:
	default:
	}
}

// forget drops the entry for id, for the paths that have just made it.
func (s *Session) forget(id uint32) {
	s.mu.Lock()
	delete(s.streams, id)
	s.mu.Unlock()
}

// forget drops st from the streams, for the paths that run later. A later
// stream may hold its id: that one stays.
func (st *stream) forget() {
	s := st.s
	s.mu.Lock()
	if s.streams[st.id] == st {
		delete(s.streams, st.id)
	}
	s.mu.Unlock()
}

// wait blocks until notify fires or the deadline passes. st.mu held on entry
// and exit.
func (st *stream) wait(deadline time.Time) error {
	ch := st.notify
	st.mu.Unlock()
	defer st.mu.Lock()
	if deadline.IsZero() {
		<-ch
		return nil
	}
	d := time.Until(deadline)
	if d <= 0 {
		return os.ErrDeadlineExceeded
	}
	t := time.NewTimer(d)
	defer t.Stop()
	select {
	case <-ch:
		return nil
	case <-t.C:
		return os.ErrDeadlineExceeded
	}
}

func (st *stream) Read(p []byte) (int, error) {
	st.mu.Lock()
	defer st.mu.Unlock()
	for len(st.buf) == 0 {
		if st.closed {
			return 0, net.ErrClosed
		}
		// The peer's end of stream is complete: a RESET that follows it
		// loses nothing, and fails only writes.
		if st.peerEOF {
			return 0, io.EOF
		}
		if st.err != nil {
			return 0, st.err
		}
		if err := st.wait(st.rdl); err != nil {
			return 0, err
		}
	}
	n := 0
	for n < len(p) && len(st.buf) > 0 {
		c := copy(p[n:], st.buf[0])
		n += c
		if c == len(st.buf[0]) {
			st.buf = st.buf[1:]
		} else {
			st.buf[0] = st.buf[0][c:]
		}
	}
	st.unacked += int64(n)
	if st.unacked >= st.window/2 {
		k := st.unacked
		st.unacked = 0
		go st.s.write(frame.TypeWindow, st.id, frame.Credit(uint32(k)))
	}
	return n, nil
}

func (st *stream) Write(p []byte) (int, error) {
	total := 0
	st.mu.Lock()
	defer st.mu.Unlock()
	for len(p) > 0 {
		if st.err != nil {
			return total, st.err
		}
		if st.closedLocal {
			return total, net.ErrClosed
		}
		if st.credit <= 0 {
			if err := st.wait(st.wdl); err != nil {
				return total, err
			}
			continue
		}
		took, err := st.turn(st.sending)
		if err != nil {
			return total, err
		}
		if !took {
			continue
		}
		if st.err != nil || st.closedLocal || st.credit <= 0 {
			// Changed while we waited for our turn: look again.
			<-st.sending
			continue
		}
		n := int64(len(p))
		if n > st.credit {
			n = st.credit
		}
		if n > frame.MaxPayload {
			n = frame.MaxPayload
		}
		st.credit -= n
		chunk := p[:n]
		st.mu.Unlock()
		b, err := frame.Encode(frame.Frame{Type: frame.TypeData, Stream: st.id, Payload: chunk})
		st.mu.Lock()
		// The chunk is ours to send even if Close comes now: it waits for it.
		if err == nil {
			_, err = st.turn(st.s.wmu)
		}
		if err != nil {
			st.credit += n // nothing was sent
			st.wake()
			<-st.sending
			return total, err
		}
		st.mu.Unlock()
		err = st.s.put(b)
		<-st.sending
		st.mu.Lock()
		if err != nil {
			return total, err
		}
		total += int(n)
		p = p[n:]
	}
	return total, nil
}

// Close sends CLOSE, unless CloseWrite did: this side sends no more. Reading
// after it fails. It returns once CLOSE is written, after the data already
// queued, or, on a stalled link (see stallGrace), with nil and CLOSE still
// queued: it is lost only if the session ends first.
// A peer in the class network that goes on writing, or does not end its side
// within lingerTimeout, is sent RESET: the half-duplex close of RFC 1122,
// 4.2.2.13. A connection to the outside is not reset.
func (st *stream) Close() error {
	st.mu.Lock()
	if st.closedLocal && !st.closed {
		// CloseWrite sends CLOSE: only the reading is left to end.
		st.endReading()
		st.mu.Unlock()
		st.settle()
		return nil
	}
	if st.closedLocal {
		st.mu.Unlock()
		return nil
	}
	st.closedLocal = true
	peerDone := st.peerEOF
	st.endReading()
	st.mu.Unlock()
	return st.closeWith(peerDone)
}

// closeWith sends CLOSE, without keeping the caller on a stalled link.
func (st *stream) closeWith(peerDone bool) error {
	return st.s.soon(func() error {
		err := st.sendClose()
		if peerDone {
			st.forget()
		}
		return err
	})
}

// endReading fails every later Read and discards what was not read. st.mu held.
func (st *stream) endReading() {
	st.closed = true
	if st.err == nil {
		st.err = net.ErrClosed
	}
	st.lost = len(st.buf) > 0
	st.buf = nil
	st.wake()
}

// settle arranges the end of a stream that this side closed and the peer has
// not: at once if the peer's data was discarded, else after lingerTimeout.
// Never before CLOSE is written, so on the wire RESET follows all accepted
// data. A stream to the outside is never reset: the gateway still holds data
// it has not written there, and drops it on RESET. The gateway ends such a
// stream itself, by its idle and lifetime limits.
func (st *stream) settle() {
	st.mu.Lock()
	defer st.mu.Unlock()
	if !st.closed || !st.sentClose || st.peerEOF || st.over {
		return
	}
	if st.outside {
		return
	}
	if st.lost {
		go st.abandon() // the caller may be the read loop, which must not write
	} else if st.linger == nil {
		st.linger = time.AfterFunc(lingerTimeout, st.abandon)
	}
}

// abandon releases the stream with a RESET, once.
func (st *stream) abandon() {
	st.mu.Lock()
	done := st.peerEOF || st.over
	st.over = true
	st.stopLinger()
	st.mu.Unlock()
	if done {
		return
	}
	st.forget()
	_ = st.s.write(frame.TypeReset, st.id, nil)
}

// drop is for a session that ended: no RESET is due any more.
func (st *stream) drop() {
	st.mu.Lock()
	st.over = true
	st.stopLinger()
	st.mu.Unlock()
}

// outside reports whether a is beyond the class network: the relay sends such
// a connection through its gateway.
func (s *Session) outside(a netip.Addr) bool {
	p, err := netip.ParsePrefix(s.welcome.GetNetwork().GetCidr())
	return err == nil && !p.Contains(a)
}

// stopLinger drops the pending RESET. st.mu held.
func (st *stream) stopLinger() {
	if st.linger != nil {
		st.linger.Stop()
	}
}

// CloseWrite half-closes: the peer reads EOF, this side can still read.
func (st *stream) CloseWrite() error {
	st.mu.Lock()
	if st.closedLocal {
		st.mu.Unlock()
		return nil
	}
	st.closedLocal = true
	peerDone := st.peerEOF
	st.wake() // a Write waiting for credit will send no more
	st.mu.Unlock()
	return st.closeWith(peerDone)
}

// sendClose writes CLOSE after the chunk being sent, if any. closedLocal is
// set by then, so no other chunk follows.
func (st *stream) sendClose() error {
	var err error
	select {
	case st.sending <- struct{}{}:
		err = st.s.write(frame.TypeClose, st.id, nil)
		<-st.sending
	case <-st.s.done:
		err = st.s.Err()
	}
	st.mu.Lock()
	st.sentClose = true
	st.mu.Unlock()
	st.settle() // a Close that ran meanwhile waits for this
	return err
}

func (st *stream) LocalAddr() net.Addr  { return net.TCPAddrFromAddrPort(st.local) }
func (st *stream) RemoteAddr() net.Addr { return net.TCPAddrFromAddrPort(st.remote) }

func (st *stream) SetDeadline(t time.Time) error {
	st.mu.Lock()
	st.rdl, st.wdl = t, t
	st.arm()
	st.wake()
	st.mu.Unlock()
	return nil
}

func (st *stream) SetReadDeadline(t time.Time) error {
	st.mu.Lock()
	st.rdl = t
	st.wake()
	st.mu.Unlock()
	return nil
}

func (st *stream) SetWriteDeadline(t time.Time) error {
	st.mu.Lock()
	st.wdl = t
	st.arm()
	st.wake()
	st.mu.Unlock()
	return nil
}

// Dial connects to addr ("tcp") or returns a connected datagram socket
// ("udp"). On an ended session, "udp" returns a closed socket and a nil error.
func (e *Endpoint) Dial(ctx context.Context, network string, addr netip.AddrPort) (net.Conn, error) {
	p, err := protoOf(network)
	if err != nil {
		return nil, err
	}
	if p == v1.Protocol_PROTOCOL_UDP {
		return e.dialUDP(addr), nil
	}
	s := e.s
	s.mu.Lock()
	if s.err != nil {
		s.mu.Unlock()
		return nil, s.err
	}
	id := s.allocID()
	st := newStream(s, id)
	st.remote = addr
	st.outside = s.outside(addr.Addr())
	s.streams[id] = st
	s.mu.Unlock()
	if err := s.connect(ctx, id, &v1.Connect{PortId: e.port.Id, DstIp: addr.Addr().String(), DstPort: uint32(addr.Port())}); err != nil {
		s.forget(id)
		return nil, err
	}
	select {
	case err := <-st.accepted:
		if err != nil {
			return nil, &net.OpError{Op: "dial", Net: "tcp", Addr: net.TCPAddrFromAddrPort(addr), Err: err}
		}
		return st, nil
	case <-ctx.Done():
		st.forget()
		s.reset(id)
		return nil, ctx.Err()
	case <-s.done:
		return nil, s.Err()
	}
}

// Listener accepts streams on one port. It implements net.Listener.
type Listener struct {
	e     *Endpoint
	key   lkey
	addr  netip.AddrPort
	queue chan *stream
	once  sync.Once
	done  chan struct{}

	unlistening atomic.Bool // an UNLISTEN is waiting to be written
}

// Listen listens on port ("tcp"; 0 picks an ephemeral one).
func (e *Endpoint) Listen(ctx context.Context, network string, port uint16) (*Listener, error) {
	p, err := protoOf(network)
	if err != nil || p != v1.Protocol_PROTOCOL_TCP {
		return nil, errors.New("Listen: tcp only; ListenPacket for udp")
	}
	n, err := e.listen(ctx, p, port)
	if err != nil {
		return nil, err
	}
	l := &Listener{e: e, key: lkey{e.port.Id, p, n}, addr: netip.AddrPortFrom(e.addr, uint16(n)),
		queue: make(chan *stream, 64), done: make(chan struct{})}
	e.s.mu.Lock()
	defer e.s.mu.Unlock()
	// The session may have ended since the relay answered.
	if e.s.err != nil {
		return nil, e.s.err
	}
	e.s.listeners[l.key] = l
	return l, nil
}

func (s *Session) incoming(id uint32, m *v1.Incoming) {
	// The relay's ids are even: an odd one is a stream of this side, and a
	// frame out of place ends the session.
	if frame.ClientStream(id) {
		s.fail(errors.New("relay: incoming connection on a client stream id"))
		return
	}
	s.mu.Lock()
	l := s.listeners[lkey{m.PortId, v1.Protocol_PROTOCOL_TCP, m.ListenPort}]
	if l == nil {
		s.mu.Unlock()
		go s.writeMsg(frame.TypeRefuse, id, &v1.Result{Code: v1.Code_CODE_REFUSED, Message: "not listening"})
		return
	}
	st := newStream(s, id)
	if a, err := netip.ParseAddr(m.SrcIp); err == nil {
		st.remote = netip.AddrPortFrom(a, uint16(m.SrcPort))
	}
	st.local = l.addr
	if len(l.queue) == cap(l.queue) {
		// Backlog full: refuse, as a full SYN queue would. Only this
		// goroutine (the read loop) adds to the queue, so the test holds.
		s.mu.Unlock()
		go s.writeMsg(frame.TypeRefuse, id, &v1.Result{Code: v1.Code_CODE_REFUSED, Message: "backlog full"})
		return
	}
	s.streams[id] = st
	s.mu.Unlock()
	// ACCEPT goes out before the application can write on the stream: the
	// relay refuses DATA before ACCEPT.
	if err := s.write(frame.TypeAccept, id, nil); err != nil {
		s.forget(id)
		return
	}
	l.queue <- st
}

// Accept waits for the next connection.
func (l *Listener) Accept() (net.Conn, error) {
	select {
	case st := <-l.queue:
		return st, nil
	case <-l.done:
		return nil, net.ErrClosed
	case <-l.e.s.done:
		return nil, l.e.s.Err()
	}
}

func (l *Listener) closeLocal() { l.once.Do(func() { close(l.done) }) }

// Close stops listening. Its UNLISTEN is written after the messages of the
// closes made before it; on a stalled link (see stallGrace) Close returns nil
// with it still queued.
func (l *Listener) Close() error {
	l.closeLocal()
	s := l.e.s
	s.mu.Lock()
	if cur, ok := s.listeners[l.key]; ok && cur != l {
		// The port was listened on again, after a Detach: it is not this
		// listener's to close, here or at the relay.
		s.mu.Unlock()
		return nil
	}
	delete(s.listeners, l.key)
	s.mu.Unlock()
	return s.farewell(&l.unlistening, l.key, frame.TypeUnlisten, &v1.Unlisten{PortId: l.key.port, Protocol: l.key.proto, Port: l.key.num})
}

// Addr is the listening address.
func (l *Listener) Addr() net.Addr { return net.TCPAddrFromAddrPort(l.addr) }

// Port is the listening port.
func (l *Listener) Port() uint16 { return l.addr.Port() }

var _ net.Listener = (*Listener)(nil)
var _ net.Conn = (*stream)(nil)

// ensure context import is used in every build.
var _ = context.Background
