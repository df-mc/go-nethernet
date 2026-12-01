package nethernet

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"net"
	"runtime"
	"strings"
	"sync"
	"testing"
	"time"
)

func TestDialListenerTrickleICE(t *testing.T) {
	testDialListener(t, false)
}

func TestDialListenerNonTrickleICE(t *testing.T) {
	testDialListener(t, true)
}

func TestDialedConnSurvivesSignalingCloseAfterNegotiation(t *testing.T) {
	client, server := newMemorySignalingPair("1", "2")
	defer server.close()

	l, err := (ListenConfig{AllowAnonymous: true}).Listen(server)
	if err != nil {
		t.Fatalf("Listen() error = %v", err)
	}
	defer l.Close()

	accepted := make(chan net.Conn, 1)
	acceptErr := make(chan error, 1)
	go func() {
		conn, err := l.Accept()
		if err != nil {
			acceptErr <- err
			return
		}
		accepted <- conn
	}()

	ctx, cancel := context.WithTimeout(context.Background(), time.Second*10)
	defer cancel()

	conn, err := (Dialer{}).DialContext(ctx, server.NetworkID(), client)
	if err != nil {
		t.Fatalf("DialContext() error = %v", err)
	}
	defer conn.Close()

	var serverConn net.Conn
	select {
	case serverConn = <-accepted:
	case err := <-acceptErr:
		t.Fatalf("Accept() error = %v", err)
	case <-ctx.Done():
		t.Fatalf("Accept() timed out: %v", ctx.Err())
	}
	defer serverConn.Close()

	client.close()
	select {
	case <-conn.Context().Done():
		t.Fatalf("dialed conn closed when signaling closed: %v", context.Cause(conn.Context()))
	case <-time.After(time.Millisecond * 50):
	}

	read := make(chan string, 1)
	readErr := make(chan error, 1)
	go func() {
		b := make([]byte, 32)
		n, err := serverConn.Read(b)
		if err != nil {
			readErr <- err
			return
		}
		read <- string(b[:n])
	}()

	const payload = "after-signaling-close"
	if _, err := conn.Write([]byte(payload)); err != nil {
		t.Fatalf("Write() after signaling close error = %v", err)
	}
	select {
	case got := <-read:
		if got != payload {
			t.Fatalf("Read() = %q, want %q", got, payload)
		}
	case err := <-readErr:
		t.Fatalf("Read() error = %v", err)
	case <-ctx.Done():
		t.Fatalf("Read() timed out: %v", ctx.Err())
	}
}

func TestConcurrentDialersShareSignaling(t *testing.T) {
	client, server := newMemorySignalingPair("1", "2")
	defer client.close()
	defer server.close()

	l, err := (ListenConfig{AllowAnonymous: true}).Listen(server)
	if err != nil {
		t.Fatalf("Listen() error = %v", err)
	}
	defer l.Close()

	ctx, cancel := context.WithTimeout(context.Background(), time.Second*10)
	defer cancel()

	accepted := make(chan net.Conn, 2)
	acceptErr := make(chan error, 1)
	go func() {
		for range 2 {
			conn, err := l.Accept()
			if err != nil {
				acceptErr <- err
				return
			}
			accepted <- conn
		}
	}()

	type dialResult struct {
		conn *Conn
		err  error
	}
	dialed := make(chan dialResult, 2)
	for i := range 2 {
		go func(connectionID uint64) {
			conn, err := (Dialer{ConnectionID: connectionID}).DialContext(ctx, server.NetworkID(), client)
			dialed <- dialResult{conn: conn, err: err}
		}(uint64(i + 1))
	}

	clientConns := make([]*Conn, 0, 2)
	for range 2 {
		select {
		case result := <-dialed:
			if result.err != nil {
				t.Fatalf("DialContext() error = %v", result.err)
			}
			clientConns = append(clientConns, result.conn)
			defer result.conn.Close()
		case <-ctx.Done():
			t.Fatalf("DialContext() timed out: %v", ctx.Err())
		}
	}

	serverConns := make([]net.Conn, 0, 2)
	for range 2 {
		select {
		case conn := <-accepted:
			serverConns = append(serverConns, conn)
			defer conn.Close()
		case err := <-acceptErr:
			t.Fatalf("Accept() error = %v", err)
		case <-ctx.Done():
			t.Fatalf("Accept() timed out: %v", ctx.Err())
		}
	}

	read := make(chan string, 2)
	readErr := make(chan error, 2)
	for _, conn := range serverConns {
		go func(conn net.Conn) {
			b := make([]byte, 32)
			n, err := conn.Read(b)
			if err != nil {
				readErr <- err
				return
			}
			read <- string(b[:n])
		}(conn)
	}

	payloads := []string{"first", "second"}
	for i, conn := range clientConns {
		if _, err := conn.Write([]byte(payloads[i])); err != nil {
			t.Fatalf("Write(%q) error = %v", payloads[i], err)
		}
	}

	got := make(map[string]int)
	for range 2 {
		select {
		case payload := <-read:
			got[payload]++
		case err := <-readErr:
			t.Fatalf("Read() error = %v", err)
		case <-ctx.Done():
			t.Fatalf("Read() timed out: %v", ctx.Err())
		}
	}
	for _, payload := range payloads {
		if got[payload] != 1 {
			t.Fatalf("received %q %d times, want once; all payloads: %#v", payload, got[payload], got)
		}
	}
}

func TestListenerRejectsDuplicateConn(t *testing.T) {
	client, server := newMemorySignalingPair("1", "2")
	defer client.close()
	defer server.close()

	l, err := (ListenConfig{AllowAnonymous: true}).Listen(server)
	if err != nil {
		t.Fatalf("Listen() error = %v", err)
	}
	defer l.Close()

	ctx, cancel := context.WithTimeout(t.Context(), time.Second*10)
	defer cancel()

	firstConn, err := Dialer{ConnectionID: 20}.DialContext(ctx, server.NetworkID(), client)
	if err != nil {
		t.Fatalf("DialContext = %s, expected nil", err)
	}
	defer firstConn.Close()

	_, err = Dialer{ConnectionID: 20}.DialContext(ctx, server.NetworkID(), client)
	if err == nil {
		t.Fatal("DialContext = nil, expected to return error")
	}
}

func testDialListener(t *testing.T, disableTrickle bool) {
	t.Helper()

	client, server := newMemorySignalingPair("1", "2")
	defer client.close()
	defer server.close()

	l, err := (ListenConfig{DisableTrickleICE: disableTrickle, AllowAnonymous: true}).Listen(server)
	if err != nil {
		t.Fatalf("Listen() error = %v", err)
	}
	defer l.Close()

	accepted := make(chan net.Conn, 1)
	acceptErr := make(chan error, 1)
	go func() {
		conn, err := l.Accept()
		if err != nil {
			acceptErr <- err
			return
		}
		accepted <- conn
	}()

	ctx, cancel := context.WithTimeout(context.Background(), time.Second*10)
	defer cancel()

	var d Dialer
	d.DisableTrickleICE = disableTrickle
	conn, err := d.DialContext(ctx, server.NetworkID(), client)
	if err != nil {
		t.Fatalf("DialContext() error = %v", err)
	}
	defer conn.Close()

	var serverConn net.Conn
	select {
	case serverConn = <-accepted:
	case err := <-acceptErr:
		t.Fatalf("Accept() error = %v", err)
	case <-ctx.Done():
		t.Fatalf("Accept() timed out: %v", ctx.Err())
	}
	defer serverConn.Close()

	if disableTrickle {
		if got := client.signalCount(SignalTypeCandidate) + server.signalCount(SignalTypeCandidate); got != 0 {
			t.Fatalf("candidate signals = %d, want 0 for non-trickle ICE", got)
		}
	} else {
		if got := client.signalCount(SignalTypeCandidate) + server.signalCount(SignalTypeCandidate); got == 0 {
			t.Fatal("candidate signals = 0, want trickled candidates")
		}
	}

	read := make(chan []byte, 1)
	readErr := make(chan error, 1)
	go func() {
		b := make([]byte, 32)
		n, err := serverConn.Read(b)
		if err != nil {
			readErr <- err
			return
		}
		read <- b[:n]
	}()

	const payload = "hello"
	if _, err := conn.Write([]byte(payload)); err != nil {
		t.Fatalf("Write() error = %v", err)
	}
	select {
	case got := <-read:
		if string(got) != payload {
			t.Fatalf("Read() = %q, want %q", got, payload)
		}
	case err := <-readErr:
		t.Fatalf("Read() error = %v", err)
	case <-ctx.Done():
		t.Fatalf("Read() timed out: %v", ctx.Err())
	}
}

type memorySignalingBus struct {
	mu        sync.RWMutex
	endpoints map[string]*memorySignaling
}

type memorySignaling struct {
	id     string
	bus    *memorySignalingBus
	ctx    context.Context
	cancel context.CancelFunc

	mu        sync.Mutex
	next      int
	notifiers map[int]Notifier

	stats signalStats
}

type signalStats struct {
	mu     sync.Mutex
	counts map[string]int
}

func newMemorySignalingPair(clientID, serverID string) (*memorySignaling, *memorySignaling) {
	bus := &memorySignalingBus{endpoints: make(map[string]*memorySignaling)}
	client := newMemorySignaling(bus, clientID)
	server := newMemorySignaling(bus, serverID)
	bus.endpoints[clientID] = client
	bus.endpoints[serverID] = server
	return client, server
}

func newMemorySignaling(bus *memorySignalingBus, id string) *memorySignaling {
	ctx, cancel := context.WithCancelCause(context.Background())
	return &memorySignaling{
		id:        id,
		bus:       bus,
		ctx:       ctx,
		cancel:    func() { cancel(net.ErrClosed) },
		notifiers: make(map[int]Notifier),
		stats: signalStats{
			counts: make(map[string]int),
		},
	}
}

func (s *memorySignaling) Signal(ctx context.Context, signal *Signal) error {
	s.recordSignal(signal.Type)
	if signal.Type == SignalTypeCandidate {
		time.Sleep(time.Millisecond)
	}

	s.bus.mu.RLock()
	peer := s.bus.endpoints[signal.NetworkID]
	s.bus.mu.RUnlock()
	if peer == nil {
		return fmt.Errorf("no endpoint found for network ID %q", signal.NetworkID)
	}

	delivered := *signal
	delivered.NetworkID = s.id
	return peer.deliver(ctx, &delivered)
}

func (s *memorySignaling) Notify(n Notifier) func() {
	s.mu.Lock()
	id := s.next
	s.next++
	s.notifiers[id] = n
	s.mu.Unlock()

	var once sync.Once
	return func() {
		once.Do(func() {
			s.mu.Lock()
			delete(s.notifiers, id)
			s.mu.Unlock()
		})
	}
}

func (s *memorySignaling) Context() context.Context { return s.ctx }

func (*memorySignaling) Credentials(context.Context) (*Credentials, error) { return nil, nil }

func (s *memorySignaling) NetworkID() string { return s.id }

func (*memorySignaling) PongData([]byte) {}

func (s *memorySignaling) close() { s.cancel() }

func (s *memorySignaling) deliver(ctx context.Context, signal *Signal) error {
	s.mu.Lock()
	notifiers := make([]Notifier, 0, len(s.notifiers))
	for _, n := range s.notifiers {
		notifiers = append(notifiers, n)
	}
	s.mu.Unlock()

	for _, n := range notifiers {
		delivered := *signal
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-s.ctx.Done():
			return context.Cause(s.ctx)
		default:
		}
		_ = n.NotifySignal(&delivered)
	}
	return nil
}

func (s *memorySignaling) recordSignal(signalType string) {
	s.stats.mu.Lock()
	defer s.stats.mu.Unlock()
	s.stats.counts[signalType]++
}

func (s *memorySignaling) signalCount(signalType string) int {
	s.stats.mu.Lock()
	defer s.stats.mu.Unlock()
	return s.stats.counts[signalType]
}

func TestRemoteErrorsAfterNegotiation(t *testing.T) {
	for _, receiver := range []string{"listener", "dialer"} {
		t.Run(receiver, func(t *testing.T) {
			client, server := newMemorySignalingPair("client", "server")
			t.Cleanup(client.close)
			t.Cleanup(server.close)
			l, clientConn, serverConn := dialAcceptedListener(t, client, server)
			waitListenerState(t, l, 0, 1)
			conn, sender, receiverSignaling := serverConn, client, server
			if receiver == "dialer" {
				conn, sender, receiverSignaling = clientConn, server, client
			}
			addr := conn.LocalAddr().(*Addr)
			for _, signal := range []Signal{
				{Type: SignalTypeError, Data: "invalid"},
				{Type: SignalTypeError, Data: "2147483648"},
				{Type: "UNKNOWN", Data: "data"},
			} {
				signal.NetworkID, signal.ConnectionID = addr.NetworkID, addr.ConnectionID
				if err := sender.Signal(t.Context(), &signal); err != nil {
					t.Fatal(err)
				}
			}
			checkConnPayload(t, clientConn, serverConn, []byte("client remains connected"))
			checkConnPayload(t, serverConn, clientConn, []byte("server remains connected"))
			if got := receiverSignaling.signalCount(SignalTypeError); got != 0 {
				t.Fatalf("receiver sent %d error replies to malformed signals", got)
			}
			// A valid error follows the discarded signals on the same signaling path.
			if err := sender.Signal(t.Context(), &Signal{
				Type: SignalTypeError, NetworkID: addr.NetworkID, ConnectionID: addr.ConnectionID, Data: "-12suffix",
			}); err != nil {
				t.Fatal(err)
			}
			select {
			case <-conn.Context().Done():
				want := "nethernet: remote peer notified connection failure (code: -12)"
				if got := context.Cause(conn.Context()).Error(); got != want {
					t.Fatalf("connection cause = %q, want %q", got, want)
				}
			case <-time.After(5 * time.Second):
				t.Fatal("parsed error signal did not close the connection")
			}
		})
	}
}

// TestCloseDeliversDataWrittenJustBefore covers a final message written right before Close, such as
// a disconnect packet: Close must not stop the transports while the peer has yet to acknowledge it.
func TestCloseDeliversDataWrittenJustBefore(t *testing.T) {
	conn, serverConn := dialPair(t)

	const (
		messages    = 4
		messageSize = 64 << 10
	)
	received := make(chan int, 1)
	go func() {
		total := 0
		b := make([]byte, messageSize)
		for total < messages*messageSize {
			n, err := conn.Read(b)
			total += n
			if err != nil {
				break
			}
		}
		received <- total
	}()

	payload := make([]byte, messageSize)
	for i := range messages {
		if _, err := serverConn.Write(payload); err != nil {
			t.Fatalf("Write() #%d error = %v", i, err)
		}
	}
	if err := serverConn.Close(); err != nil {
		t.Fatalf("Close() error = %v", err)
	}

	select {
	case got := <-received:
		if got != messages*messageSize {
			t.Fatalf("received %d bytes before close, want %d", got, messages*messageSize)
		}
	case <-time.After(10 * time.Second):
		t.Fatal("Read() timed out")
	}
}

// TestCloseLingersAfterAcknowledgement covers a client that reads once per frame: the connection must
// stay up briefly after the final message is acknowledged, or the client may see the closure first.
func TestCloseLingersAfterAcknowledgement(t *testing.T) {
	_, serverConn := dialPair(t)

	if _, err := serverConn.Write([]byte("disconnect")); err != nil {
		t.Fatalf("Write() error = %v", err)
	}
	start := time.Now()
	if err := serverConn.Close(); err != nil {
		t.Fatalf("Close() error = %v", err)
	}
	if elapsed := time.Since(start); elapsed < closeLinger {
		t.Fatalf("Close() returned after %v, want at least %v", elapsed, closeLinger)
	}
}

// TestReceiveReturnsPacketsBeforeRemoteClosure covers a reader that is busy when the remote peer
// sends its final messages and closes: they must still be read before the closure is reported.
func TestReceiveReturnsPacketsBeforeRemoteClosure(t *testing.T) {
	conn, serverConn := dialPair(t)

	want := []string{"first", "disconnect"}
	for _, m := range want {
		if _, err := serverConn.Write([]byte(m)); err != nil {
			t.Fatalf("Write(%q) error = %v", m, err)
		}
	}
	if err := serverConn.Close(); err != nil {
		t.Fatalf("Close() error = %v", err)
	}
	select {
	case <-conn.(*Conn).Context().Done():
	case <-time.After(10 * time.Second):
		t.Fatal("remote closure was not observed")
	}

	for _, m := range want {
		pk, err := conn.(*Conn).ReadPacket()
		if err != nil {
			t.Fatalf("ReadPacket() error = %v, want %q", err, m)
		}
		if string(pk) != m {
			t.Fatalf("ReadPacket() = %q, want %q", pk, m)
		}
	}
	if _, err := conn.(*Conn).ReadPacket(); !errors.Is(err, net.ErrClosed) {
		t.Fatalf("ReadPacket() after final packet error = %v, want net.ErrClosed", err)
	}
}

// TestAbortEndsCloseWaitingForAcknowledgement covers a peer that stops reading: Abort must not wait
// for it, and must end a Close that is waiting for it.
func TestAbortEndsCloseWaitingForAcknowledgement(t *testing.T) {
	_, serverConn := dialPair(t)
	conn := serverConn.(*Conn)

	// The dialed side never reads, so Pion stops acknowledging once its receive buffer is full.
	payload := make([]byte, 1<<20)
	for i := range 4 {
		if _, err := conn.Write(payload); err != nil {
			t.Fatalf("Write() #%d error = %v", i, err)
		}
	}
	closed := make(chan error, 1)
	go func() { closed <- conn.Close() }()
	select {
	case err := <-closed:
		t.Fatalf("Close() returned %v before the peer acknowledged the data", err)
	case <-time.After(200 * time.Millisecond):
	}

	start := time.Now()
	if err := conn.Abort(); err != nil {
		t.Fatalf("Abort() error = %v", err)
	}
	select {
	case <-closed:
	case <-time.After(time.Second):
		t.Fatal("Close() still waiting after Abort()")
	}
	if elapsed := time.Since(start); elapsed > time.Second {
		t.Fatalf("Abort() and Close() took %v, want well under closeDrainTimeout", elapsed)
	}
}

// dialPair returns a dialed Conn and the Conn its Listener accepted, both closed on cleanup.
func dialPair(t testing.TB) (dialed, accepted net.Conn) {
	t.Helper()
	client, server := newMemorySignalingPair("1", "2")
	t.Cleanup(client.close)
	t.Cleanup(server.close)

	l, err := (ListenConfig{AllowAnonymous: true}).Listen(server)
	if err != nil {
		t.Fatalf("Listen() error = %v", err)
	}
	t.Cleanup(func() { _ = l.Close() })

	acceptedCh := make(chan net.Conn, 1)
	acceptErr := make(chan error, 1)
	go func() {
		conn, err := l.Accept()
		if err != nil {
			acceptErr <- err
			return
		}
		acceptedCh <- conn
	}()

	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	dialed, err = (Dialer{}).DialContext(ctx, server.NetworkID(), client)
	if err != nil {
		t.Fatalf("DialContext() error = %v", err)
	}
	t.Cleanup(func() { _ = dialed.Close() })

	select {
	case accepted = <-acceptedCh:
	case err := <-acceptErr:
		t.Fatalf("Accept() error = %v", err)
	case <-ctx.Done():
		t.Fatalf("Accept() timed out: %v", ctx.Err())
	}
	t.Cleanup(func() { _ = accepted.Close() })
	return dialed, accepted
}

// TestSendKeepsMessageBoundaries covers segment framing: each message, segmented or not, arrives
// whole and alone, including after a larger one was framed.
func TestSendKeepsMessageBoundaries(t *testing.T) {
	dialed, accepted := dialPair(t)
	sender, receiver := dialed.(*Conn), accepted.(*Conn)
	const segmentSize = 16
	sender.maxSegmentPayload.Store(segmentSize)

	for _, size := range []int{1, segmentSize - 1, segmentSize, segmentSize + 1, 5*segmentSize + 3, 2, 1000, segmentSize} {
		want := make([]byte, size)
		for i := range want {
			want[i] = byte(size + i)
		}
		if n, err := sender.Write(want); err != nil || n != size {
			t.Fatalf("Write(%d bytes) = %d, %v", size, n, err)
		}
		got, err := receiver.ReadPacket()
		if err != nil {
			t.Fatalf("ReadPacket() error = %v", err)
		}
		if !bytes.Equal(got, want) {
			t.Fatalf("ReadPacket() = %v, want %v", got, want)
		}
	}
}

// A large message must not leave its segment-sized frame cached on the data channel.
func TestSendDropsOversizedFrameBuffer(t *testing.T) {
	dialed, accepted := dialPair(t)
	sender, receiver := dialed.(*Conn), accepted.(*Conn)
	for _, size := range []int{maxCachedFrame * 4, 1} {
		if _, err := sender.Write(make([]byte, size)); err != nil {
			t.Fatalf("Write(%d bytes) error = %v", size, err)
		}
		if _, err := receiver.ReadPacket(); err != nil {
			t.Fatalf("ReadPacket() error = %v", err)
		}
		if c := cap(sender.channel(MessageReliabilityReliable).sendBuf); c > maxCachedFrame {
			t.Fatalf("after %d-byte Write, cached frame buffer cap = %d, want <= %d", size, c, maxCachedFrame)
		}
	}
}

// A frame that fits the cache must not outgrow it, or every later frame of that size allocates again.
func TestSendCachesFramesUpToLimit(t *testing.T) {
	dialed, accepted := dialPair(t)
	sender, receiver := dialed.(*Conn), accepted.(*Conn)
	for _, size := range []int{13 << 10, 15 << 10} {
		if _, err := sender.Write(make([]byte, size)); err != nil {
			t.Fatalf("Write(%d bytes) error = %v", size, err)
		}
		if _, err := receiver.ReadPacket(); err != nil {
			t.Fatalf("ReadPacket() error = %v", err)
		}
		if c := cap(sender.channel(MessageReliabilityReliable).sendBuf); c <= size {
			t.Fatalf("after %d-byte Write, cached frame buffer cap = %d, want > %d", size, c, size)
		}
	}
}

// Segments larger than the cache share one frame buffer within a Send.
func TestSendReusesFrameAcrossSegments(t *testing.T) {
	dialed, accepted := dialPair(t)
	sender, receiver := dialed.(*Conn), accepted.(*Conn)
	segment := int(sender.maxSegmentPayload.Load())
	data := make([]byte, 4*segment)

	defer func(rate int) { runtime.MemProfileRate = rate }(runtime.MemProfileRate)
	runtime.MemProfileRate = 1
	before := sendAllocBytes()
	if _, err := sender.Write(data); err != nil {
		t.Fatalf("Write() error = %v", err)
	}
	allocated := sendAllocBytes() - before
	if _, err := receiver.ReadPacket(); err != nil {
		t.Fatalf("ReadPacket() error = %v", err)
	}
	if allocated > int64(2*segment) {
		t.Fatalf("Send allocated %d bytes for 4 segments of %d, want one frame", allocated, segment)
	}
}

// sendAllocBytes returns the bytes allocated so far directly by Conn.Send, from the heap profile.
func sendAllocBytes() (n int64) {
	runtime.GC() // The profile covers allocations up to the last completed GC.
	records := make([]runtime.MemProfileRecord, 1<<16)
	count, ok := runtime.MemProfile(records, true)
	if !ok {
		panic("memory profile buffer too small")
	}
	for _, r := range records[:count] {
		frames := runtime.CallersFrames(r.Stack())
		for {
			f, more := frames.Next()
			if !strings.HasPrefix(f.Function, "runtime.") {
				if strings.HasSuffix(f.Function, ".(*Conn).Send") {
					n += r.AllocBytes
				}
				break
			}
			if !more {
				break
			}
		}
	}
	return n
}

// TestConcurrentSendAndClose covers senders sharing a data channel: segments must not interleave,
// and a Close racing with them must not race their writes.
func TestConcurrentSendAndClose(t *testing.T) {
	dialed, accepted := dialPair(t)
	sender, receiver := dialed.(*Conn), accepted.(*Conn)
	sender.maxSegmentPayload.Store(8)

	const senders, messages = 4, 50
	var wg sync.WaitGroup
	for s := range senders {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for m := range messages {
				msg := fmt.Appendf(nil, "sender %d message %d %s", s, m, bytes.Repeat([]byte{byte('a' + s)}, m))
				if _, err := sender.Write(msg); err != nil {
					t.Errorf("Write() error = %v", err)
					_ = receiver.Close() // Ends the reader, which would otherwise wait for the missing packets.
					return
				}
			}
		}()
	}
	seen := make(map[string]bool)
	for range senders * messages {
		pk, err := receiver.ReadPacket()
		if err != nil {
			t.Errorf("ReadPacket() error = %v", err)
			break
		}
		var s, m int
		if _, err := fmt.Sscanf(string(pk), "sender %d message %d", &s, &m); err != nil {
			t.Fatalf("ReadPacket() = %q: %v", pk, err)
		}
		if want := fmt.Sprintf("sender %d message %d %s", s, m, bytes.Repeat([]byte{byte('a' + s)}, m)); string(pk) != want || seen[want] {
			t.Fatalf("ReadPacket() = %q, want %q once", pk, want)
		}
		seen[string(pk)] = true
	}
	wg.Wait()

	for range senders {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for {
				if _, err := sender.Write([]byte("after close starts, long enough to segment")); err != nil {
					if !errors.Is(err, net.ErrClosed) {
						t.Errorf("Write() during Close error = %v, want net.ErrClosed", err)
					}
					return
				}
			}
		}()
	}
	_ = sender.Abort()
	wg.Wait()
}

// BenchmarkSendReceive measures one message sent and received over loopback.
func BenchmarkSendReceive(b *testing.B) {
	for _, size := range []int{256, 4 << 10, 64 << 10, maxMessageSize + 1000} {
		b.Run(fmt.Sprintf("%dB", size), func(b *testing.B) {
			dialed, accepted := dialPair(b)
			sender, receiver := dialed.(*Conn), accepted.(*Conn)
			msg := make([]byte, size)
			b.SetBytes(int64(size))
			b.ReportAllocs()
			for b.Loop() {
				if _, err := sender.Write(msg); err != nil {
					b.Fatal(err)
				}
				if pk, err := receiver.ReadPacket(); err != nil || len(pk) != size {
					b.Fatalf("ReadPacket() = %d bytes, %v", len(pk), err)
				}
			}
		})
	}
}
