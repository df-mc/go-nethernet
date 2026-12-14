package nethernet

import (
	"context"
	"crypto/ecdsa"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"math"
	"math/rand/v2"
	"net"
	"net/netip"
	"slices"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/pion/ice/v5"
	"github.com/pion/sdp/v3"
	"github.com/pion/transport/v5"
	"github.com/pion/transport/v5/stdnet"
	"github.com/pion/webrtc/v5"
)

// Conn is an implementation of [net.Conn] for a peer connection between a specific remote
// NetherNet network/connection. Conn is safe for concurrent use by multiple goroutines except
// Read and ReadPacket.
//
// A Conn represents a WebRTC peer connection using ICE, DTLS, and SCTP transports and encapsulates
// two data channels labeled 'ReliableDataChannel' and 'UnreliableDataChannel'. Most methods within
// Conn utilize the 'ReliableDataChannel', as the functionality of the 'UnreliableDataChannel' is less defined.
//
// A Conn may be established by dialing a remote network ID using [Dialer.DialContext] (and other aliases),
// or by accepting connections from a Listener that listens on a local network.
//
// Conn does not use [webrtc.PeerConnection], because it needs to build custom
// [sdp.SessionDescription] values during negotiation.
//
// Once established and negotiated through either Dialer or Listener, Conn handles messages sent
// over the 'ReliableDataChannel' (which may be read using Read or ReadPacket), and ensures closure
// of its WebRTC transports to confirm that all transports within Conn are closed.
type Conn struct {
	ice      *webrtc.ICETransport
	dtls     *webrtc.DTLSTransport
	sctp     *webrtc.SCTPTransport
	gatherer *webrtc.ICEGatherer

	// description is the local session description for the Conn.
	// newConn builds it from the local parameters of each underlying transport.
	description *Description

	// publicKey is the public key which identifies the remote entity behind this Conn.
	publicKey *ecdsa.PublicKey

	// candidates includes all [webrtc.ICECandidate] signaled from the remote connection.
	// New candidates are appended atomically to the slice. It is guarded by candidatesMu.
	candidates []webrtc.ICECandidate
	// candidatesMu guards candidates from concurrent read-write access.
	candidatesMu sync.Mutex

	// negotiator is either Listener or Dialer that the Conn has been negotiated through.
	negotiator negotiator

	// channels contains *dataChannel used for sending messages in multiple MessageReliability.
	//
	// There is currently two data channels labeled 'ReliableDataChannel' and 'UnreliableDataChannel'
	// that are expected to both open during negotiating a new Conn.
	channels [messageReliabilityCapacity]*dataChannel
	// channelsMu guards channels from concurrent read-write access during startup and closure.
	channelsMu sync.RWMutex
	// maxSegmentPayload is the negotiated SCTP message size minus the one-byte
	// NetherNet fragment header.
	maxSegmentPayload atomic.Uint32

	readMu  sync.Mutex
	readBuf []byte

	// once ensures that the Conn transports are closed only once.
	once sync.Once

	log *slog.Logger

	// id is the random ID assigned to this connection.
	// It will appear in [Signal.ConnectionID].
	id uint64
	// networkID and localNetworkID are the IDs of the remote and local NetherNet networks.
	networkID, localNetworkID string

	// ctx is the background context associated with the Conn.
	ctx context.Context
	// cancel is the function used to cancel the ctx with a cause.
	// The first cause is preserved.
	cancel context.CancelCauseFunc
}

// Read receives a message from the 'ReliableDataChannel'. The bytes of the message data are copied to
// the given data. An error may be returned if the Conn has been closed by [Conn.Close].
func (conn *Conn) Read(b []byte) (n int, err error) {
	conn.readMu.Lock()
	defer conn.readMu.Unlock()

	if len(conn.readBuf) == 0 {
		pk, err := conn.Receive(MessageReliabilityReliable)
		if err != nil {
			return n, err
		}
		conn.readBuf = pk
	}
	n = copy(b, conn.readBuf)
	conn.readBuf = conn.readBuf[n:]
	if len(conn.readBuf) == 0 {
		conn.readBuf = nil
	}
	return n, nil
}

// Receive receives a packet in fully reconstructed state combined from multiple segments
// received from the data channel responsible for the MessageReliability. An error may be
// returned if the Conn has been closed by [Conn.Close].
func (conn *Conn) Receive(r MessageReliability) ([]byte, error) {
	if r >= messageReliabilityCapacity {
		return nil, fmt.Errorf("invalid message reliability: %d", r)
	}
	ch := conn.channel(r)
	select {
	case pk := <-ch.packets:
		return pk, nil
	case <-conn.ctx.Done():
		// Messages that arrived before the closure come first, so the final one a remote peer
		// sends before closing, such as a disconnect, is not lost.
		<-ch.readDone
		if pk, ok := ch.takePending(); ok {
			return pk, nil
		}
		return nil, errors.Join(context.Cause(conn.ctx), net.ErrClosed)
	}
}

// ReadPacket receives a message from the 'ReliableDataChannel' and returns the bytes. It is
// implemented for Minecraft read operations to avoid some bugs related to the Read method in
// their decoder.
func (conn *Conn) ReadPacket() ([]byte, error) {
	return conn.Receive(MessageReliabilityReliable)
}

// BatchHeader always returns a nil slice as no header is prefixed before packets.
func (conn *Conn) BatchHeader() []byte {
	return nil
}

// DisableEncryption always reports true as no encryption should be done on Minecraft connection.
// Disabling encryption is insecure and may allow attackers to replay Login packets.
// Servers should perform additional verification (for example, ensuring the player
// joined the Xbox Live multiplayer session) to confirm the client is legitimately
// authenticated.
func (conn *Conn) DisableEncryption() bool {
	return true
}

// PublicKey returns the authenticated public key of the remote peer.
//
// The peer has proven possession of the corresponding private key
// by signing the SDP fingerprint assertion used to bind its identity
// to the DTLS certificates of this WebRTC peer connection.
//
// If the connection was established without identity assertion, nil
// is returned.
func (conn *Conn) PublicKey() *ecdsa.PublicKey {
	return conn.publicKey
}

// Context returns the background context associated with the Conn.
// The returned context is canceled when the Conn is no longer usable.
// Its cancellation cause describes the reason the Conn was closed.
func (conn *Conn) Context() context.Context {
	return conn.ctx
}

// Write writes the data into the 'ReliableDataChannel'. If the data exceeds 10000 bytes, it is split into
// multiple segments. An error may be returned while writing a segment or if the Conn has been closed by [Conn.Close].
func (conn *Conn) Write(b []byte) (n int, err error) {
	return conn.Send(b, MessageReliabilityReliable)
}

// Send writes the data into the data channel responsible for the given MessageReliability.
// If the data exceeds 10,000 bytes, it is split into multiple segments. An error may be
// returned while writing one or more segments or the Conn has been closed by [Conn.Close].
func (conn *Conn) Send(data []byte, reliability MessageReliability) (n int, err error) {
	select {
	case <-conn.ctx.Done():
		return 0, closedWriteError(context.Cause(conn.ctx))
	default:
		if reliability >= messageReliabilityCapacity {
			return 0, fmt.Errorf("invalid message reliability: %d", reliability)
		}
		segmentSize := int(conn.maxSegmentPayload.Load())
		if segmentSize == 0 {
			segmentSize = maxMessageSize
		}
		if reliability == MessageReliabilityUnreliable && len(data) > segmentSize {
			return 0, fmt.Errorf("data larger than %d (received: %d) cannot be sent over UnreliableDataChannel", segmentSize, len(data))
		}
		d := conn.channel(reliability)

		// Hold the lock for the entire segmented write to prevent interleaving.
		d.write.Lock()
		defer d.write.Unlock()

		// Each segment is prefixed with a uint8 remaining-segment counter that starts
		// at totalSegments-1 and decrements to 0 for the final segment. Vanilla
		// limits the total number of segments to math.MaxUint8 (255).
		totalSegments := 0
		if len(data) != 0 {
			totalSegments = (len(data)-1)/segmentSize + 1
		}
		if totalSegments > math.MaxUint8 {
			return 0, fmt.Errorf("data too large: %d bytes requires %d segments (max %d)", len(data), totalSegments, math.MaxUint8)
		}

		buf := d.sendBuf
		remaining := totalSegments - 1
		for i := 0; i < len(data); i += segmentSize {
			frag := data[i:min(len(data), i+segmentSize)]
			if cap(buf) <= len(frag) {
				buf = make([]byte, 0, len(frag)+1) // Sized exactly, so a frame that fits the cache never grows past it.
			}
			frame := append(append(buf[:0], uint8(remaining)), frag...)
			if err := d.Send(frame); err != nil {
				return n, fmt.Errorf("write segment #%d: %w", totalSegments-1-remaining, closedWriteError(err))
			}
			n += len(frag)
			remaining--
		}
		if cap(buf) <= maxCachedFrame {
			d.sendBuf = buf // A larger frame is reused across segments but not kept, so it does not pin a full segment.
		}
		return n, nil
	}
}

// closedWriteError wraps the given cause with [net.ErrClosed] so callers
// can detect connection closure by using [errors.Is](err, net.ErrClosed).
// If cause is already [net.ErrClosed], it is returned as-is to preserve
// the original error.
func closedWriteError(cause error) error {
	if errors.Is(cause, net.ErrClosed) {
		return cause
	}
	return errors.Join(net.ErrClosed, cause)
}

// Latency returns the current latency to the remote connection as half the current round trip time
// (RTT) of the selected ICE candidate pair, which is also what the vanilla client reports as its ping.
// ICE measures it with the connectivity and consent checks that both peers answer immediately, and
// refreshes it every keepalive interval. If no candidate pair is selected or it has not been measured,
// Latency returns 0.
//
// The Smoothed Round Trip Time of the SCTP transport is not used, because each SCTP sample also
// includes the time the peer holds a delayed acknowledgement, which for messages sent once per tick
// is the whole interval between them.
func (conn *Conn) Latency() time.Duration {
	stats, ok := conn.ice.GetSelectedCandidatePairStats()
	if !ok {
		return 0
	}
	return time.Duration(stats.CurrentRoundTripTime*float64(time.Second)) / 2
}

// SetDeadline is a no-op implementation of [net.Conn.SetDeadline] and returns ErrUnsupported.
func (*Conn) SetDeadline(time.Time) error {
	return ErrUnsupported
}

// SetReadDeadline is a no-op implementation of [net.Conn.SetReadDeadline] and returns ErrUnsupported.
func (*Conn) SetReadDeadline(time.Time) error {
	return ErrUnsupported
}

// SetWriteDeadline is a no-op implementation of [net.Conn.SetWriteDeadline] and returns ErrUnsupported.
func (*Conn) SetWriteDeadline(time.Time) error {
	return ErrUnsupported
}

// LocalAddr returns an Addr that includes the local network ID of the Conn with locally-gathered
// ICE candidates.
func (conn *Conn) LocalAddr() net.Addr {
	addr := &Addr{
		NetworkID:    conn.localNetworkID,
		ConnectionID: conn.id,
	}
	pair, _ := conn.ice.GetSelectedCandidatePair()
	if pair != nil {
		addr.SelectedCandidate = pair.Local
	}
	candidates, err := conn.gatherer.GetLocalCandidates()
	if err == nil {
		addr.Candidates = candidates
	}
	return addr
}

// RemoteAddr returns an Addr that includes the remote network ID of the Conn with remotely-signaled
// ICE candidates. Candidates are atomically added when a Signal of type SignalTypeCandidate has been handled.
func (conn *Conn) RemoteAddr() net.Addr {
	addr := conn.remoteAddr()

	conn.candidatesMu.Lock()
	addr.Candidates = slices.Clone(conn.candidates)
	conn.candidatesMu.Unlock()

	pair, _ := conn.ice.GetSelectedCandidatePair()
	if pair != nil {
		addr.SelectedCandidate = pair.Remote
	}
	return addr
}

// remoteAddr returns a base Addr without ICE candidates signaled from the remote connection.
// It is used by [Conn.RemoteAddr] for returning the Addr with candidates and also by [Listener]
// for using Addr as the key for Conn.
func (conn *Conn) remoteAddr() *Addr {
	return &Addr{
		NetworkID:    conn.networkID,
		ConnectionID: conn.id,
	}
}

// close cancels the background context with the provided cause, so that may be returned by
// current-blocking methods such as [Conn.Read], then closes each transport of the Conn. Messages
// already received stay readable: Pion keeps delivering them after SCTP stops.
func (conn *Conn) close(cause error) (err error) {
	conn.once.Do(func() {
		if cause != nil {
			conn.log.Debug("connection is closing with a cause", slog.Any("cause", cause))
		}
		conn.cancel(cause)
		conn.negotiator.handleClose(conn)

		channels := conn.snapshotChannels()
		for _, ch := range channels {
			if ch != nil {
				ch.stop()
			}
		}

		err = errors.Join(
			conn.sctp.Stop(),
			conn.dtls.Stop(),
			conn.ice.Stop(),
			conn.gatherer.Close(),
		)
		// Pion ends a read loop once SCTP stops, but Receive must not wait on one that never started.
		time.AfterFunc(readLoopEndTimeout, func() {
			for _, ch := range channels {
				if ch != nil {
					ch.endRead()
				}
			}
		})
	})
	return err
}

// channel returns the dataChannel for the given MessageReliability.
func (conn *Conn) channel(r MessageReliability) *dataChannel {
	conn.channelsMu.RLock()
	defer conn.channelsMu.RUnlock()
	return conn.channels[r]
}

// storeChannel stores ch for the given MessageReliability if no channel has
// been stored yet. It returns the previously stored channel, or nil on success.
func (conn *Conn) storeChannel(r MessageReliability, ch *dataChannel) (existing *dataChannel) {
	conn.channelsMu.Lock()
	defer conn.channelsMu.Unlock()
	existing = conn.channels[r]
	if existing == nil {
		conn.channels[r] = ch
	}
	return existing
}

// snapshotChannels returns a copy of the channels array for safe iteration
// without holding the lock.
func (conn *Conn) snapshotChannels() [messageReliabilityCapacity]*dataChannel {
	conn.channelsMu.RLock()
	defer conn.channelsMu.RUnlock()
	return conn.channels
}

// Close waits up to three seconds for the remote peer to acknowledge data already written, then closes
// the 'ReliableDataChannel' and 'UnreliableDataChannel', then closes the SCTP, DTLS,
// and ICE transports of the Conn. An error may be returned using [errors.Join], which contains
// non-nil errors encountered during closure.
func (conn *Conn) Close() (err error) {
	conn.drain(closeDrainTimeout)
	// Closing a Pion data channel discards messages it has yet to deliver, so only do it to
	// notify a remote peer that is still connected.
	if conn.ctx.Err() == nil {
		for _, ch := range conn.snapshotChannels() {
			if ch != nil {
				err = errors.Join(err, ch.Close())
			}
		}
	}
	return errors.Join(err, conn.close(net.ErrClosed))
}

// Abort closes the Conn like Close, but discards data the remote peer has yet to acknowledge
// instead of waiting for it. It also ends a Close that is still waiting.
func (conn *Conn) Abort() error {
	return conn.close(net.ErrClosed)
}

const (
	// readLoopEndTimeout bounds how long Receive waits after closure for Pion to deliver
	// messages it already received.
	readLoopEndTimeout = time.Second
	// closeDrainTimeout bounds how long [Conn.Close] waits for the remote peer to acknowledge
	// data already written, so a peer that stopped reading cannot hold Close open. It outlasts
	// one SCTP retransmission, which waits at least a second, so one lost final message still arrives.
	closeDrainTimeout = 3 * time.Second
	// drainPollInterval is how often drain checks the data channels for unacknowledged data.
	drainPollInterval = 5 * time.Millisecond
	// closeLinger is how long Close keeps the transports up after the last acknowledgement. On a
	// busy connection that comes milliseconds after delivery, and a client that sees the closure in
	// the same frame as a final message may never read it.
	closeLinger = 100 * time.Millisecond
)

// drain waits until the remote peer has acknowledged all data written to the data channels,
// because stopping the SCTP transport discards whatever it still buffers: a final message such as
// a disconnect would never arrive. Once acknowledged it waits closeLinger. It returns early once the
// Conn closes for another reason, and gives up after timeout.
func (conn *Conn) drain(timeout time.Duration) {
	if conn.bufferedAmount() == 0 {
		return
	}
	deadline := time.NewTimer(timeout)
	defer deadline.Stop()
	ticker := time.NewTicker(drainPollInterval)
	defer ticker.Stop()
	for conn.bufferedAmount() != 0 {
		select {
		case <-conn.ctx.Done():
			return
		case <-deadline.C:
			return
		case <-ticker.C:
		}
	}
	select {
	case <-conn.ctx.Done():
	case <-time.After(closeLinger):
	}
}

// bufferedAmount returns the number of bytes written to the open data channels that the remote
// peer has not acknowledged yet.
func (conn *Conn) bufferedAmount() (n uint64) {
	for _, ch := range conn.snapshotChannels() {
		if ch != nil && ch.ReadyState() == webrtc.DataChannelStateOpen {
			n += ch.BufferedAmount()
		}
	}
	return n
}

// isTerminalICEState reports whether an ICE transport can no longer recover.
func isTerminalICEState(state webrtc.ICETransportState) bool {
	return state == webrtc.ICETransportStateClosed || state == webrtc.ICETransportStateFailed
}

// handleTransports registers handlers for all underlying transports and data channels
// associated with the Conn. It also ensures that the Conn is closed if an unrecoverable
// error has occurred in any of the underlying transports and data channels.
func (conn *Conn) handleTransports() {
	conn.ice.OnConnectionStateChange(func(state webrtc.ICETransportState) {
		if isTerminalICEState(state) {
			// This handler function itself is invoked while holding an internal lock, so call close in a goroutine to avoid deadlock.
			go conn.close(fmt.Errorf("nethernet: ICE transport entered unrecoverable state: %s", state))
		}
	})
	conn.dtls.OnStateChange(func(state webrtc.DTLSTransportState) {
		switch state {
		case webrtc.DTLSTransportStateClosed, webrtc.DTLSTransportStateFailed:
			// This handler function itself is invoked while holding an internal lock, so call close in a goroutine to avoid deadlock.
			go conn.close(fmt.Errorf("nethernet: DTLS transport entered unrecoverable state: %s", state))
		default:
		}
	})
	conn.sctp.OnClose(func(err error) {
		var e error
		if err != nil {
			e = fmt.Errorf("nethernet: SCTP transport closed: %w", err)
		} else {
			e = errors.New("nethernet: SCTP transport closed")
		}
		// This handler function itself is invoked while holding an internal lock, so call close in a goroutine to avoid deadlock.
		go conn.close(e)
	})
}

// handleSignal handles an incoming Signal signaled from the remote connection.
//
// If the Signal is of SignalTypeCandidate, it parses a [webrtc.ICECandidate] from its data and
// adds it to the ICE transport of the Conn.
//
// If the Signal is of SignalTypeError, it cancels the Conn immediately and closes
// its transports in the background.
func (conn *Conn) handleSignal(signal *Signal) error {
	select {
	case <-conn.Context().Done():
		return context.Cause(conn.Context())
	default:
	}

	switch signal.Type {
	case SignalTypeCandidate:
		candidate, err := parseRemoteCandidate(signal.Data)
		if err != nil {
			return err
		}
		if err := conn.addRemoteCandidate(candidate); err != nil {
			return err
		}
	case SignalTypeError:
		code, err := parseSignalErrorCode(signal.Data)
		if err != nil {
			return fmt.Errorf("parse error code: %w", err)
		}
		cause := fmt.Errorf("nethernet: remote peer notified connection failure (code: %d)", code)
		conn.cancel(cause)
		go conn.close(cause)
	default:
		return fmt.Errorf("unknown signal type: %s", signal.Type)
	}
	return nil
}

// parseRemoteCandidate parses a raw ICE candidate string into a [webrtc.ICECandidate].
// It accepts formats with or without an "a=" prefix; [ice.UnmarshalCandidate] handles
// the "candidate:" prefix.
func parseRemoteCandidate(data string) (webrtc.ICECandidate, error) {
	s := strings.TrimSpace(data)
	s = strings.TrimPrefix(s, "a=")

	candidate, err := ice.UnmarshalCandidate(s)
	if err != nil {
		return webrtc.ICECandidate{}, fmt.Errorf("decode candidate: %w", err)
	}
	protocol, err := webrtc.NewICEProtocol(candidate.NetworkType().NetworkShort())
	if err != nil {
		return webrtc.ICECandidate{}, fmt.Errorf("parse ICE protocol: %w", err)
	}
	i := webrtc.ICECandidate{
		Foundation: candidate.Foundation(),
		Priority:   candidate.Priority(),
		Address:    candidate.Address(),
		Protocol:   protocol,
		Port:       uint16(candidate.Port()),
		Component:  candidate.Component(),
		Typ:        webrtc.ICECandidateType(candidate.Type()),
		TCPType:    candidate.TCPType().String(),
	}
	if addr, ok := candidate.GetExtension("raddr"); ok {
		port, _ := candidate.GetExtension("rport")
		n, err := strconv.ParseUint(port.Value, 10, 16)
		if err != nil {
			return webrtc.ICECandidate{}, fmt.Errorf("parse related port: %w", err)
		}
		i.RelatedAddress, i.RelatedPort = addr.Value, uint16(n)
	}
	return i, nil
}

// addRemoteCandidate adds an ICE candidate to the connection's ICE transport and
// tracks it in the candidates slice. It closes candidateReceived on the first
// candidate to signal that ICE gathering may proceed.
func (conn *Conn) addRemoteCandidate(candidate webrtc.ICECandidate) error {
	if err := conn.ice.AddRemoteCandidate(&candidate); err != nil {
		return fmt.Errorf("add remote candidate: %w", err)
	}

	conn.candidatesMu.Lock()
	defer conn.candidatesMu.Unlock()
	conn.candidates = append(conn.candidates, candidate)
	return nil
}

// maxMessageSize is the maximum payload size for a single message segment.
// This is 256KB (262144 bytes) minus 1 byte for the segment counter,
// matching the 'a=max-message-size' value in the SDP sent by vanilla peer connections.
const maxMessageSize = 262143

// vanillaSCTPReceiveWindow is libwebrtc's dcsctp receive buffer, which vanilla peers advertise in the SCTP INIT
// in place of pion's 1 MiB. A message is delivered only once all of its fragments fit the buffer.
const vanillaSCTPReceiveWindow = 5 << 20

// NewSettingEngine returns a [webrtc.SettingEngine] with vanilla's SCTP receive window and a network that skips
// stopped interfaces, known VM adapters and MAC-derived IPv6 addresses. Use SetNet to override the network
// if this removes the only IPv6 route.
func NewSettingEngine() webrtc.SettingEngine {
	var settings webrtc.SettingEngine
	settings.SetSCTPMaxReceiveBufferSize(vanillaSCTPReceiveWindow)
	settings.SetNet(&hostNet{})
	return settings
}

// hostNet is the system network as hostInterfaces lists it. It reads the interfaces on every call, so one
// value serves every connection of a [webrtc.API] and follows a change of network.
type hostNet struct{ stdnet.Net }

func (*hostNet) Interfaces() ([]*transport.Interface, error) {
	system, err := stdnet.NewNet()
	if err != nil {
		return nil, err
	}
	all, _ := system.Interfaces()
	return hostInterfaces(all), nil
}

// hostInterfaces returns the running interfaces of all, without the host-only adapters of virtual machines,
// each with the addresses that hostAddress keeps.
func hostInterfaces(all []*transport.Interface) []*transport.Interface {
	hosts := make([]*transport.Interface, 0, len(all))
	for _, ifc := range all {
		name := ifc.Name
		if ifc.Flags&net.FlagRunning == 0 || strings.HasPrefix(name, "vmnet") || strings.HasPrefix(name, "vnic") ||
			strings.HasPrefix(name, "vboxnet") || strings.HasPrefix(name, "VMware Network Adapter") {
			continue
		}
		host := transport.NewInterface(ifc.Interface)
		addrs, _ := ifc.Addrs()
		for _, addr := range addrs {
			if hostAddress(addr) {
				host.AddAddress(addr)
			}
		}
		hosts = append(hosts, host)
	}
	return hosts
}

// hostAddress reports whether addr is worth a host candidate. 0.0.0.0/8 is not, and neither is an IPv6 address
// with the EUI-64 identifier of a universal MAC, which would tell every peer the adapter's hardware address.
func hostAddress(addr net.Addr) bool {
	ipNet, ok := addr.(*net.IPNet)
	if !ok {
		return true
	}
	ip := ipNet.IP
	if ip4 := ip.To4(); ip4 != nil {
		return ip4[0] != 0
	}
	return !macDerived(ip)
}

// macDerived reports whether ip is an IPv6 address with the EUI-64 identifier of a universal MAC.
func macDerived(ip net.IP) bool {
	return len(ip) == net.IPv6len && ip[8]&0x02 != 0 && ip[11] == 0xff && ip[12] == 0xfe
}

// ParseDescription parses a [sdp.SessionDescription] signaled from a remote connection.
// It transforms the fields of the [sdp.SessionDescription] into a Description, which can be
// used to start ICE, DTLS, and SCTP transports for a Conn.
//
// The function ensures for required attributes: 'ice-ufrag', 'ice-pwd','fingerprint', 'setup'
// and 'max-message-size'. An error may be returned if any of these attributes are missing or invalid.
func ParseDescription(d *sdp.SessionDescription) (*Description, error) {
	if len(d.MediaDescriptions) != 1 {
		return nil, fmt.Errorf("unexpected number of media descriptions: %d, expected 1", len(d.MediaDescriptions))
	}
	m := d.MediaDescriptions[0]

	ufrag, ok := m.Attribute("ice-ufrag")
	if !ok {
		return nil, errors.New("missing ice-ufrag attribute")
	}
	pwd, ok := m.Attribute("ice-pwd")
	if !ok {
		return nil, errors.New("missing ice-pwd attribute")
	}

	attr, ok := m.Attribute("fingerprint")
	if !ok {
		attr, ok = d.Attribute("fingerprint")
		if !ok {
			return nil, errors.New("missing fingerprint attribute")
		}
	}
	fingerprint := strings.Split(attr, " ")
	if len(fingerprint) != 2 {
		return nil, fmt.Errorf("invalid fingerprint: %s", attr)
	}
	fingerprintAlgorithm, fingerprintValue := fingerprint[0], fingerprint[1]

	var identity *RemoteIdentity
	if attr, ok := d.Attribute("identity"); ok {
		b, err := base64.StdEncoding.DecodeString(attr)
		if err != nil {
			return nil, fmt.Errorf("decode identity assertion in base64: %w", err)
		}
		if err := json.Unmarshal(b, &identity); err != nil {
			return nil, fmt.Errorf("decode identity assertion: %w", err)
		}
		if identity == nil || !identity.Valid() {
			return nil, fmt.Errorf("malformed identity attribute: %s", b)
		}
	}

	attr, ok = m.Attribute("setup")
	if !ok {
		return nil, errors.New("missing setup attribute")
	}
	var role webrtc.DTLSRole
	switch attr {
	case sdp.ConnectionRoleActive.String():
		role = webrtc.DTLSRoleClient
	case sdp.ConnectionRolePassive.String():
		role = webrtc.DTLSRoleServer
	case sdp.ConnectionRoleActpass.String():
		role = webrtc.DTLSRoleAuto
	default:
		return nil, fmt.Errorf("invalid setup attribute: %s", attr)
	}

	attr, ok = m.Attribute("max-message-size")
	if !ok {
		return nil, errors.New("missing max-message-size attribute")
	}
	maxMessageSize, err := strconv.ParseUint(attr, 10, 32)
	if err != nil {
		return nil, fmt.Errorf("parse max-message-size attribute as uint32: %w", err)
	}
	if maxMessageSize <= 1 {
		return nil, fmt.Errorf("max-message-size attribute must exceed one byte: %d", maxMessageSize)
	}

	var candidates []webrtc.ICECandidate
	for _, attr := range append(d.Attributes, m.Attributes...) {
		if !attr.IsICECandidate() {
			continue
		}
		candidate, err := parseRemoteCandidate(attr.Value)
		if err != nil {
			return nil, fmt.Errorf("parse remote candidate: %w", err)
		}
		candidates = append(candidates, candidate)
	}

	return &Description{
		ICE: webrtc.ICEParameters{
			UsernameFragment: ufrag,
			Password:         pwd,
		},
		DTLS: webrtc.DTLSParameters{
			Role: role,
			Fingerprints: []webrtc.DTLSFingerprint{
				{
					Algorithm: fingerprintAlgorithm,
					Value:     fingerprintValue,
				},
			},
		},
		SCTP: webrtc.SCTPCapabilities{
			MaxMessageSize: uint32(maxMessageSize),
		},
		Identity:   identity,
		Candidates: candidates,
	}, nil
}

// gatherCandidates blocks until local ICE gathering completes and returns every
// candidate produced by the gatherer that signaledCandidate signals.
//
// It is used for non-trickle ICE, where all local candidates must be known
// before the offer or answer is encoded so they can be embedded into the SDP.
//
// The gather is aborted if ctx is canceled or if conn is closed.
func (conn *Conn) gatherCandidates(ctx context.Context) ([]webrtc.ICECandidate, error) {
	var candidates []webrtc.ICECandidate
	complete := make(chan struct{})
	conn.gatherer.OnLocalCandidate(func(candidate *webrtc.ICECandidate) {
		if candidate == nil {
			conn.log.Debug("end of candidate")
			close(complete)
			return
		}
		if signaled, ok := signaledCandidate(*candidate); ok {
			candidates = append(candidates, signaled)
		}
	})
	if err := conn.gatherer.Gather(); err != nil {
		return nil, fmt.Errorf("start gathering local candidates: %w", err)
	}
	select {
	case <-complete:
		return candidates, nil
	case <-ctx.Done():
		return nil, ctx.Err()
	case <-conn.ctx.Done():
		return nil, context.Cause(conn.ctx)
	}
}

// signaledCandidate returns a local candidate as signaled to the remote peer, and false for a server-reflexive
// one with a MAC-derived address, which is not signaled. A MAC-derived related address is blanked.
func signaledCandidate(candidate webrtc.ICECandidate) (webrtc.ICECandidate, bool) {
	if candidate.Typ == webrtc.ICECandidateTypeSrflx && macDerived(net.ParseIP(candidate.Address)) {
		return candidate, false
	}
	if macDerived(net.ParseIP(candidate.RelatedAddress)) {
		candidate.RelatedAddress, candidate.RelatedPort = "0.0.0.0", 0
		if ip, err := netip.ParseAddr(candidate.Address); err == nil && ip.Is6() {
			candidate.RelatedAddress = "::"
		}
	}
	return candidate, true
}

// trickleCandidates starts local ICE gathering for trickle ICE and signals each
// discovered candidate to the remote peer through signaling.
//
// It must be called after the local offer or answer has been signaled, because
// candidates are sent as separate [SignalTypeCandidate] messages instead of
// being embedded in the SDP.
func (conn *Conn) trickleCandidates(signaling Signaling) error {
	var candidateIndex atomic.Uint32 // incremented when allocating 'network-id' for each candidate
	conn.gatherer.OnLocalCandidate(func(candidate *webrtc.ICECandidate) {
		// ICEGatherer already tracks its internal state, so we don't need to check if the connection is closed.
		if candidate == nil {
			conn.log.Debug("end of candidate")
			return
		}
		signaled, ok := signaledCandidate(*candidate)
		if !ok {
			return
		}
		// Signal the local candidate in a goroutine so candidate gathering is never blocked by signaling.
		// It uses [Conn.Context] as the parent context so signaling stops once the connection is closed.
		go conn.trickleCandidate(signaling, formatICECandidate(int(candidateIndex.Add(1)-1), signaled, conn.description.ICE, true))
	})
	return conn.gatherer.Gather()
}

// trickleCandidate sends one gathered candidate to the remote peer as a
// [SignalTypeCandidate] signal.
//
// It should run in its own goroutine to prevent blocking the ICE gatherer,
// which could otherwise cause the ICE transport to enter the failed state.
func (conn *Conn) trickleCandidate(signaling Signaling, data string) {
	// Use [Conn.Context] as the parent context so signaling stops once the
	// connection is closed.
	ctx, cancel := context.WithTimeout(conn.Context(), time.Second*15)
	defer cancel()
	if err := signaling.Signal(ctx, &Signal{
		Type:         SignalTypeCandidate,
		ConnectionID: conn.id,
		Data:         data,
		NetworkID:    conn.networkID,
	}); err != nil {
		errCtx, cancel := context.WithTimeout(conn.Context(), time.Second*15)
		defer cancel()

		// I don't think the error code will be signaled back to the remote connection, but just in case.
		if err := signaling.Signal(errCtx, &Signal{
			Type:         SignalTypeError,
			ConnectionID: conn.id,
			Data:         strconv.Itoa(ErrorCodeSignalingFailedToSend),
			NetworkID:    conn.networkID,
		}); err != nil {
			conn.log.Error("error signaling error", slog.Any("error", err))
		}
		_ = conn.close(fmt.Errorf("signal candidate: %w", err))
	}
}

// Description contains parameters necessary for starting ICE, DTLS, and SCTP transport within a Conn.
//
// It can be created either by parsing a remote [sdp.SessionDescription] or by
// filling it with local transport parameters before encoding.
//
// A negotiator (Listener or Dialer) uses parseDescription after decoding a
// SignalTypeOffer or SignalTypeAnswer payload into an [sdp.SessionDescription].
type Description struct {
	ICE  webrtc.ICEParameters
	DTLS webrtc.DTLSParameters
	SCTP webrtc.SCTPCapabilities

	Identity *RemoteIdentity

	// Candidates are inline ICE candidates included as SDP attributes.
	Candidates []webrtc.ICECandidate
}

// defaultCandidate returns the ICE candidate to be used as the connection address for the media section in SDP.
// It returns a zero candidate with false when trickle ICE is enabled or none of the candidates are suitable.
// See https://webrtc.googlesource.com/src/+/refs/heads/main/api/jsep.cc#43.
func (desc Description) defaultCandidate() (candidate webrtc.ICECandidate, _ bool) {
	if len(desc.Candidates) == 0 {
		return candidate, false
	}
	var (
		currentFamily     uint8
		currentPreference uint16
		selected          bool
	)
	for _, c := range desc.Candidates {
		if c.Protocol != webrtc.ICEProtocolUDP || c.Component != uint16(webrtc.ICEComponentRTP) {
			continue
		}
		var family uint8
		if ip, err := netip.ParseAddr(c.Address); err == nil {
			if ip.Is4() {
				family = 4
			} else {
				family = 6
			}
		}
		pref := typePreference(c)
		if (pref <= currentPreference && currentFamily == family) ||
			(currentFamily == 4 && family == 6) {
			// Do not use a candidate with a lower or equal preference from the same address family,
			// or an IPv6 candidate when the current candidate is IPv4.
			continue
		}
		candidate, currentFamily, currentPreference, selected = c, family, pref, true
	}
	return candidate, selected
}

// typePreference returns libwebrtc's default-candidate preference for the given [webrtc.ICECandidate].
// This preference ranks likely reachability and is distinct from the candidate's ICE priority.
// See https://webrtc.googlesource.com/src/+/refs/heads/main/api/candidate.h#141.
func typePreference(candidate webrtc.ICECandidate) uint16 {
	switch candidate.Typ {
	case webrtc.ICECandidateTypeHost:
		return 1
	case webrtc.ICECandidateTypeSrflx:
		return 2
	case webrtc.ICECandidateTypeRelay:
		return 3
	default:
		return 0
	}
}

// Encode transforms the Description into a [sdp.SessionDescription] and encodes them using the [sdp.SessionDescription.Marshal]
// method. It is called by a negotiator (Listener or Dialer) to signal an offer or answer to the remote connection with the local
// parameters of each transport within a Conn.
func (desc Description) Encode() ([]byte, error) {
	d := &sdp.SessionDescription{
		Version: 0x0,
		Origin: sdp.Origin{
			Username:       "-",
			SessionID:      rand.Uint64(),
			SessionVersion: 0x2,
			NetworkType:    "IN",
			AddressType:    "IP4",
			UnicastAddress: "127.0.0.1",
		},
		SessionName: "-",
		TimeDescriptions: []sdp.TimeDescription{
			{},
		},
		Attributes: []sdp.Attribute{
			{Key: sdp.AttrKeyGroup, Value: "BUNDLE 0"},
			sdp.NewPropertyAttribute(sdp.AttrKeyExtMapAllowMixed),
			{Key: sdp.AttrKeyMsidSemantic, Value: " WMS"},
		},
	}
	if desc.Identity != nil {
		b, err := json.Marshal(desc.Identity)
		if err != nil {
			return nil, fmt.Errorf("encode identity assertion: %w", err)
		}
		d.WithValueAttribute("identity", base64.StdEncoding.EncodeToString(b))
	}

	media := &sdp.MediaDescription{
		MediaName: sdp.MediaName{
			Media:   "application",
			Port:    sdp.RangedPort{Value: 9},
			Protos:  []string{"UDP", "DTLS", "SCTP"},
			Formats: []string{"webrtc-datachannel"},
		},
		ConnectionInformation: &sdp.ConnectionInformation{
			NetworkType: "IN",
			AddressType: "IP4",
			Address: &sdp.Address{
				Address: "0.0.0.0",
			},
		},
	}

	// Use the default candidate's address as the connection address for
	// the media description whenever possible.
	if candidate, ok := desc.defaultCandidate(); ok {
		if ip, err := netip.ParseAddr(candidate.Address); err == nil {
			if ip.Is6() {
				media.ConnectionInformation.AddressType = "IP6"
			}
			media.MediaName.Port = sdp.RangedPort{Value: int(candidate.Port)}
			media.ConnectionInformation.Address = &sdp.Address{Address: candidate.Address}
		}
	}

	// When Trickle ICE is disabled, local ICE candidates are embedded directly in
	// the SDP instead of being sent later as separate candidate signals.
	//
	// This behavior can be only seen on dedicated servers with the
	// 'nethernet-disable-trickle-ice' setting property set to 'true' (including Realms).
	for i, candidate := range desc.Candidates {
		media.Attributes = append(media.Attributes, sdp.Attribute{
			Key:   sdp.AttrKeyCandidate,
			Value: formatICECandidate(i, candidate, desc.ICE, false),
		})
	}

	media.WithICECredentials(desc.ICE.UsernameFragment, desc.ICE.Password)
	media.WithValueAttribute(sdp.AttrKeyICEOptions, "trickle") // ice-options:trickle is always present even if the connection is non-trickle
	for _, fingerprint := range desc.DTLS.Fingerprints {
		media.WithFingerprint(fingerprint.Algorithm, fingerprint.Value)
	}
	media.WithValueAttribute(sdp.AttrKeyConnectionSetup, desc.connectionRole(desc.DTLS.Role).String())
	media.WithValueAttribute(sdp.AttrKeyMID, "0")
	media.WithValueAttribute("sctp-port", "5000")
	media.WithValueAttribute("max-message-size", strconv.FormatUint(maxMessageSize+1, 10))

	return d.WithMedia(media).Marshal()
}

// connectionRole returns a [sdp.ConnectionRole] indicating the local DTLS role. It is called
// by Encode to include the role into the media description of local [sdp.SessionDescription]
// as a [sdp.Attribute] of 'setup'.
func (desc Description) connectionRole(role webrtc.DTLSRole) sdp.ConnectionRole {
	switch role {
	case webrtc.DTLSRoleClient:
		// The server will send ClientHello to the client.
		return sdp.ConnectionRoleActive
	case webrtc.DTLSRoleServer:
		// The client will send ClientHello to the server.
		return sdp.ConnectionRolePassive
	default:
		// The client asks the server to choose which role to initiate DTLS.
		return sdp.ConnectionRoleActpass
	}
}

// newConn creates a peer Conn using the provided [webrtc.API].
// It initiates the ICE, DTLS, and SCTP transports, and attaches callback
// handlers so the Conn closes if any transport enters an unrecoverable state.
//
// The caller must register [SCTPTransport.OnDataChannel] immediately on
// the returned Conn, then use [Conn.description] to signal an offer or
// answer to the remote peer.
func newConn(api *webrtc.API, gathererOpts webrtc.ICEGatherOptions, id uint64, networkID, localNetworkID string, n negotiator, localDescriptionErrorCode int) (*Conn, error) {
	gatherer, err := api.NewICEGatherer(gathererOpts)
	if err != nil {
		return nil, wrapSignalError(fmt.Errorf("create ICE gatherer: %w", err), ErrorCodeFailedToCreatePeerConnection)
	}
	iceTransport := api.NewICETransport(gatherer)
	dtlsTransport, err := api.NewDTLSTransport(iceTransport, nil)
	if err != nil {
		return nil, wrapSignalError(fmt.Errorf("create DTLS transport: %w", err), ErrorCodeFailedToCreatePeerConnection)
	}
	sctpTransport := api.NewSCTPTransport(dtlsTransport)

	iceParams, err := iceTransport.GetLocalParameters()
	if err != nil {
		return nil, wrapSignalError(fmt.Errorf("obtain local ICE parameters: %w", err), localDescriptionErrorCode)
	}
	dtlsParams, err := dtlsTransport.GetLocalParameters()
	if err != nil {
		return nil, wrapSignalError(fmt.Errorf("obtain local DTLS parameters: %w", err), localDescriptionErrorCode)
	}
	if len(dtlsParams.Fingerprints) == 0 {
		return nil, wrapSignalError(errors.New("local DTLS parameters has no fingerprints"), localDescriptionErrorCode)
	}
	for i, fingerprint := range dtlsParams.Fingerprints {
		dtlsParams.Fingerprints[i].Value = strings.ToUpper(fingerprint.Value)
	}
	sctpCapabilities := sctpTransport.GetCapabilities()

	c := &Conn{
		ice:      iceTransport,
		dtls:     dtlsTransport,
		sctp:     sctpTransport,
		gatherer: gatherer,

		description: &Description{
			ICE:  iceParams,
			DTLS: dtlsParams,
			SCTP: sctpCapabilities,
		},

		negotiator: n,

		log: n.log().With(slog.Group("connection",
			slog.Uint64("id", id),
			slog.String("networkID", networkID),
		)),

		id:             id,
		networkID:      networkID,
		localNetworkID: localNetworkID,
	}
	c.ctx, c.cancel = context.WithCancelCause(context.Background())
	c.maxSegmentPayload.Store(maxMessageSize)
	c.handleTransports()
	return c, nil
}

type negotiator interface {
	// handleClose handles closure of the Conn. It is implemented for deleting closed
	// connections on Listener.
	handleClose(conn *Conn)
	// log returns a base [slog.Logger] to be used as the logger of Conn. It will be
	// extended when creating a Conn at newConn with additional attributes such as its
	// ID and network ID.
	log() *slog.Logger
}

var ErrUnsupported = errors.New("nethernet: unsupported")
