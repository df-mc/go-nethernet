package discovery

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"maps"
	"math/rand"
	"net"
	"slices"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"time"

	"github.com/df-mc/go-nethernet"
	"github.com/wlynxg/anet"
	"golang.org/x/net/ipv6"
)

type ListenConfig struct {
	// NetworkID specifies the network ID for the NetherNet network being announced to the clients in the
	// same network. In NetherNet, it is explicitly defined as a string, but in LAN discovery it is sent as an uint8.
	NetworkID uint64

	// BroadcastAddress specifies the UDP address request packets are sent to. If nil, they go out the way
	// vanilla sends them: to port 7551 at the broadcast address of every IPv4 network and, on a dual-stack
	// socket, at the IPv6 all-nodes group [ff02::1]. The list is kept until it empties, then rebuilt.
	// Unlike vanilla, [ff02::1] is used on each interface, since not every platform has a default one.
	//
	// Receiving IPv6 multicast on Android requires a MulticastLock held by the app.
	BroadcastAddress *net.UDPAddr

	// DisableRequests stops the Listener sending request packets, for one that only announces a server.
	// Whatever its port, a Listener answers requests once [Listener.ServerData] or [Listener.PongData] is set.
	DisableRequests bool

	// Log is used for logging messages at various levels.
	Log *slog.Logger
}

// Listen starts listening on the specified address using a zero ListenConfig.
// An empty address binds port 7551 or else an ephemeral port, so requests sent
// to 7551 only reach the first Listener on a host. Any other address either binds
// or returns an error.
func Listen(addr string) (*Listener, error) {
	return ListenConfig{}.Listen(addr)
}

// Listen starts listening on the specified address. An empty address binds port 7551 or else an ephemeral
// port, so requests sent to 7551 only reach the first Listener on a host.
// Any other address either binds or returns an error.
func (conf ListenConfig) Listen(addr string) (*Listener, error) {
	if conf.Log == nil {
		conf.Log = slog.Default()
	}
	if conf.NetworkID == 0 {
		conf.NetworkID = rand.Uint64()
	}
	conn, err := listenPacket(addr)
	if err != nil {
		return nil, err
	}

	localAddr, ok := conn.LocalAddr().(*net.UDPAddr)
	if !ok {
		_ = conn.Close()
		return nil, fmt.Errorf("unexpected local address type %T", conn.LocalAddr())
	}

	l := &Listener{
		conn: conn,

		conf: conf,

		addresses: make(map[uint64]address),

		notifiers: make(map[uint32]nethernet.Notifier),
		responses: make(map[uint64]response),

		nonce:    rand.Uint64(),
		received: make(map[reliableKey]time.Time),

		closed: make(chan struct{}),
	}
	// A dual-stack socket joins [ff02::1], as vanilla's does; a socket without IPv6 leaves IPv6 discovery off.
	if localAddr.IP.To4() == nil {
		l.dualStack = true
		joinMulticast6(ipv6.NewPacketConn(conn), localNetworks(), conf.Log)
	}

	go l.listen()
	if !conf.DisableRequests {
		go l.background()
	}

	return l, nil
}

// listenPacket binds the discovery socket: a single "udp" socket binds dual-stack ([::]) where the
// platform supports it, so it carries both IPv4 and IPv6 discovery.
func listenPacket(addr string) (net.PacketConn, error) {
	lc := net.ListenConfig{Control: controlBroadcast}
	if addr != "" {
		return lc.ListenPacket(context.Background(), "udp", addr)
	}
	conn, err := lc.ListenPacket(context.Background(), "udp", ":"+strconv.Itoa(DefaultPort))
	if err != nil {
		return lc.ListenPacket(context.Background(), "udp", ":0")
	}
	return conn, nil
}

// controlBroadcast enables SO_BROADCAST on the discovery socket before it is bound, so it may send
// to IPv4 broadcast addresses.
func controlBroadcast(_, _ string, c syscall.RawConn) error {
	return c.Control(setSocketBroadcast)
}

// joinMulticast6 joins [ff02::1] on each interface with loopback off. Failures only cost IPv6 discovery,
// as every peer also sends over IPv4. An interface that appears later is not joined.
func joinMulticast6(conn multicast6Conn, networks []localNetwork, log *slog.Logger) {
	if err := conn.SetMulticastLoopback(false); err != nil {
		log.Debug("error disabling IPv6 multicast loopback", slog.Any("error", err))
	}
	joined := make(map[int]bool)
	for _, network := range networks {
		if !network.joinsMulticast6() || joined[network.ifIndex] {
			continue
		}
		joined[network.ifIndex] = true
		if err := conn.JoinGroup(&net.Interface{Index: network.ifIndex}, &net.IPAddr{IP: multicast6Group}); err != nil {
			log.Debug("error joining IPv6 discovery group", slog.Int("interface", network.ifIndex), slog.Any("error", err))
		}
	}
}

// multicast6Conn is the part of *ipv6.PacketConn the discovery socket uses.
type multicast6Conn interface {
	JoinGroup(ifi *net.Interface, group net.Addr) error
	SetMulticastLoopback(bool) error
}

// DefaultPort is the port used for LAN discovery in Minecraft: Bedrock Edition.
// Servers should listen on this port to receive RequestPacket broadcasted from clients.
const DefaultPort = 7551

// Listener represents a listener for LAN discovery. It uses UDP as the underlying protocol
// and allows both discovering servers on the network using broadcast or announcing servers
// to the clients in the network.
type Listener struct {
	conn net.PacketConn

	// conf is the ListenConfig used for [ListenConfig.Listen].
	conf ListenConfig
	// dualStack reports that conn can reach [ff02::1].
	dualStack bool
	// domain holds where requests go. Only background uses it.
	domain []*net.UDPAddr

	// pongData atomically stores the application data for responding to the clients
	// broadcasting RequestPacket with a ResponsePacket containing the same data.
	// Since it is specific to applications, it is not represented in ServerData
	// and instead []byte.
	pongData atomic.Pointer[[]byte]

	// addresses maps NetherNet network IDs to the UDP address that last sent a
	// response or message, with its time for expiry. It is guarded by addressesMu.
	addresses   map[uint64]address
	addressesMu sync.RWMutex

	// notifyCount counts the total notifiers registered for the Listener.
	// It is used as the ID for notifiers and should not be decreased at all.
	// notifyCount should be atomically accessed by holding a lock on notifiersMu.
	notifyCount uint32
	notifiers   map[uint32]nethernet.Notifier
	notifiersMu sync.RWMutex

	// responses maps NetherNet network IDs to the application data each server
	// last answered with, and when.
	responses   map[uint64]response
	responsesMu sync.RWMutex

	// nonce and sequence identify each ReliablePacket sent by the Listener.
	nonce    uint64
	sequence atomic.Uint64
	// pending holds the reliableKey of each ReliablePacket sent that is not acknowledged yet.
	pending sync.Map
	// received holds the time each ReliablePacket first arrived. Only the listen goroutine uses it.
	received map[reliableKey]time.Time

	// closed is a channel that is closed when the Listener closes.
	closed chan struct{}
	// once ensures the Listener is closed only once.
	once sync.Once
}

// Signal sends a NetherNet signal to the corresponding address for the network ID.
// A peer that supports [ReliablePacket] is sent one, which is repeated in the background until it
// is acknowledged. An older peer is sent a single [MessagePacket].
func (l *Listener) Signal(ctx context.Context, signal *nethernet.Signal) error {
	select {
	case <-ctx.Done():
		return context.Cause(ctx)
	case <-l.closed:
		return net.ErrClosed
	default:
		networkID, err := strconv.ParseUint(signal.NetworkID, 10, 64)
		if err != nil {
			return fmt.Errorf("parse network ID as uint64: %w", err)
		}

		l.addressesMu.Lock()
		l.deleteInactiveAddressesLocked(time.Now())
		addr, ok := l.addresses[networkID]
		l.addressesMu.Unlock()

		if !ok {
			return fmt.Errorf("no address found for network ID: %d", networkID)
		}

		msg := &MessagePacket{
			RecipientID: networkID,
			Data:        signal.String(),
		}
		if addr.version == 0 {
			return l.write(msg, addr.addr)
		}
		return l.writeReliable(msg, addr.addr)
	}
}

// Notify registers n to receive incoming NetherNet signals.
func (l *Listener) Notify(n nethernet.Notifier) func() {
	if n == nil {
		panic("nethernet/discovery: Listener.Notify: nil Notifier")
	}
	l.notifiersMu.Lock()
	i := l.notifyCount
	l.notifiers[i] = n
	l.notifyCount++
	l.notifiersMu.Unlock()

	return sync.OnceFunc(func() {
		l.notifiersMu.Lock()
		delete(l.notifiers, i)
		l.notifiersMu.Unlock()
	})
}

// Context returns a context that is canceled when the Listener is closed.
func (l *Listener) Context() context.Context {
	return listenerContext{l.closed}
}

// Credentials returns a nil *nethernet.Credentials with a nil error if the Listener is not closed.
func (l *Listener) Credentials(context.Context) (*nethernet.Credentials, error) {
	select {
	case <-l.closed:
		return nil, net.ErrClosed
	default:
		return nil, nil
	}
}

// NetworkID returns the numerical NetherNet network ID for the Listener in string form.
func (l *Listener) NetworkID() string {
	return strconv.FormatUint(l.conf.NetworkID, 10)
}

// Responses returns the application data of servers that answered a RequestPacket broadcast to
// [ListenConfig.BroadcastAddress] within the last five seconds, as vanilla lists LAN worlds.
func (l *Listener) Responses() map[uint64][]byte {
	return l.responsesAt(time.Now())
}

// responsesAt drops responses older than responseLifetime at now and returns the rest.
func (l *Listener) responsesAt(now time.Time) map[uint64][]byte {
	l.responsesMu.Lock()
	defer l.responsesMu.Unlock()
	maps.DeleteFunc(l.responses, func(_ uint64, r response) bool {
		return now.Sub(r.t) > responseLifetime
	})
	responses := make(map[uint64][]byte, len(l.responses))
	for id, r := range l.responses {
		responses[id] = r.data
	}
	return responses
}

// responseLifetime is how long vanilla keeps a LAN world listed after its latest response.
const responseLifetime = 5 * time.Second

// response is one server's latest application data and when it arrived.
type response struct {
	data []byte
	t    time.Time
}

// listen continuously reads packets received in the conn and calls handlePacket.
func (l *Listener) listen() {
	b := make([]byte, maxUDPPacketSize)
	for {
		n, addr, err := l.conn.ReadFrom(b)
		if err != nil {
			if !errors.Is(err, net.ErrClosed) {
				l.conf.Log.Error("error reading from conn", slog.Any("error", err))
			}
			_ = l.Close()
			return
		}
		if err := l.handlePacket(b[:n], addr); err != nil {
			l.conf.Log.Error("error handling packet", slog.Any("error", err), "from", addr)
		}
	}
}

// maxUDPPacketSize is 65,535 bytes, the maximum UDP payload size.
const maxUDPPacketSize = 65535

// write marshals pk with the Listener's network ID and sends it to addr.
func (l *Listener) write(pk Packet, addr net.Addr) error {
	_, err := l.conn.WriteTo(Marshal(pk, l.conf.NetworkID), addr)
	return err
}

// handlePacket handles a packet data received from the remote network. An addr will be mapped
// for the NetherNet ID for future use in [NetherNet.Signal], if decoding was successful.
func (l *Listener) handlePacket(data []byte, addr net.Addr) error {
	pk, h, err := unmarshal(data)
	if err != nil {
		return fmt.Errorf("decode: %w", err)
	}

	senderID := h.SenderID
	if senderID == l.conf.NetworkID {
		return nil
	}

	// Like vanilla, only responses and messages from a non-zero sender locate a peer.
	if _, request := pk.(*RequestPacket); !request && senderID != 0 {
		now := time.Now()
		l.addressesMu.Lock()
		l.deleteInactiveAddressesLocked(now)
		l.addresses[senderID] = address{networkID: senderID, version: h.Version, t: now, addr: addr}
		l.addressesMu.Unlock()
	}

	switch pk := pk.(type) {
	case *RequestPacket:
		err = l.handleRequest(addr)
	case *ResponsePacket:
		err = l.handleResponse(pk, senderID)
	case *MessagePacket:
		err = l.handleMessage(pk, senderID)
	case *ReliablePacket:
		err = l.handleReliable(pk, h, addr)
	case *AcknowledgementPacket:
		l.handleAcknowledgement(pk, senderID)
	default:
		err = fmt.Errorf("unknown packet: %T", pk)
	}

	return err
}

// handleRequest responds to a RequestPacket with a ResponsePacket containing the pongData. A Listener
// without pongData hosts nothing and ignores it.
func (l *Listener) handleRequest(addr net.Addr) error {
	data := l.pongData.Load()
	if data == nil {
		return nil
	}
	if err := l.write(&ResponsePacket{
		ApplicationData: *data,
	}, addr); err != nil {
		return fmt.Errorf("write response: %w", err)
	}
	return nil
}

// handleResponse records a server's ApplicationData and when it arrived.
func (l *Listener) handleResponse(pk *ResponsePacket, senderID uint64) error {
	l.responsesMu.Lock()
	l.responses[senderID] = response{data: pk.ApplicationData, t: time.Now()}
	l.responsesMu.Unlock()

	return nil
}

// handleMessage handles a MessagePacket sent from the remote NetherNet network.
// It discards the packet if the Data is "Ping" or empty, otherwise decodes them as a [nethernet.Signal].
func (l *Listener) handleMessage(pk *MessagePacket, senderID uint64) error {
	if pk.RecipientID != l.conf.NetworkID {
		return nil
	}
	if pk.Data == "Ping" || pk.Data == "" {
		return nil
	}

	signal := &nethernet.Signal{}
	if err := signal.UnmarshalText([]byte(pk.Data)); err != nil {
		return fmt.Errorf("decode signal: %w", err)
	}
	signal.NetworkID = strconv.FormatUint(senderID, 10)

	l.notifiersMu.RLock()
	notifiers := make([]nethernet.Notifier, 0, len(l.notifiers))
	for _, n := range l.notifiers {
		notifiers = append(notifiers, n)
	}
	l.notifiersMu.RUnlock()
	for _, n := range notifiers {
		_ = n.NotifySignal(signal)
	}

	return nil
}

// ServerData stores the ServerData for responding to the clients broadcasting
// RequestPacket with a ResponsePacket containing the binary representation.
func (l *Listener) ServerData(d *ServerData) {
	b, err := d.MarshalBinary()
	if err != nil {
		if l.conf.Log != nil {
			l.conf.Log.Error("error marshaling server data", slog.Any("error", err))
		}
		return
	}
	l.pongData.Store(&b)
}

// PongData sets the application data contained in ResponsePacket in response
// to clients broadcasting RequestPacket. It currently decodes the data as a
// pong data from Minecraft listeners.
func (l *Listener) PongData(b []byte) {
	parts := strings.Split(string(b), ";")
	if len(parts) < 9 {
		l.conf.Log.Error("unexpected pong data format", slog.String("data", string(b)))
		return
	}
	players, _ := strconv.Atoi(parts[4])
	maxPlayers, _ := strconv.Atoi(parts[5])
	gameType, ok := parsePongGameType(parts[8])
	if !ok {
		l.conf.Log.Debug("unexpected pong game type", slog.String("gametype", parts[8]))
	}

	d := &ServerData{
		ServerName:            parts[1],
		LevelName:             parts[7],
		GameType:              gameType,
		PlayerCount:           int32(players),
		MaxPlayerCount:        int32(maxPlayers),
		EditorWorld:           false,
		Hardcore:              false,
		AcceptsOnlineAuth:     true,
		AcceptsSelfSignedAuth: true,
		ConnectionType:        4,
	}
	l.ServerData(d)
}

// parsePongGameType converts the game type string from the pong data to its int32 representation.
// Returns 0 and false if the game type is not valid.
func parsePongGameType(v string) (int32, bool) {
	switch strings.ToLower(strings.TrimSpace(v)) {
	case "survival":
		return GameTypeSurvival, true
	case "creative":
		return GameTypeCreative, true
	case "adventure":
		return GameTypeAdventure, true
	}
	return 0, false
}

// Close closes the Listener. Any notifiers registered to the Listener will be stopped.
func (l *Listener) Close() (err error) {
	l.once.Do(func() {
		close(l.closed)
		err = l.conn.Close()

		l.notifiersMu.Lock()
		clear(l.notifiers)
		l.notifiersMu.Unlock()
	})
	return err
}

// background broadcasts a RequestPacket at vanilla's 2 second interval until the Listener closes.
func (l *Listener) background() {
	ticker := time.NewTicker(time.Second * 2)
	defer ticker.Stop()

	l.broadcast(localNetworks)
	for {
		select {
		case <-l.closed:
			return
		case <-ticker.C:
			l.broadcast(localNetworks)
		}
	}
}

// broadcast sends a RequestPacket to the configured address or else to the domain, which vanilla's send
// errors shrink. An empty domain sends to the limited broadcast while it is rebuilt for the next tick.
func (l *Listener) broadcast(networks func() []localNetwork) {
	if l.conf.BroadcastAddress != nil {
		_ = l.sendRequest(l.conf.BroadcastAddress)
		return
	}
	if len(l.domain) == 0 {
		l.domain = broadcastDomain(networks(), DefaultPort, l.dualStack)
		_ = l.sendRequest(&net.UDPAddr{IP: net.IPv4bcast, Port: DefaultPort})
		return
	}
	l.domain = slices.DeleteFunc(l.domain, func(addr *net.UDPAddr) bool {
		return unreachable(l.sendRequest(addr))
	})
}

// sendRequest sends a RequestPacket to addr and logs a failure.
func (l *Listener) sendRequest(addr *net.UDPAddr) error {
	err := l.write(&RequestPacket{}, addr)
	if err != nil && !errors.Is(err, net.ErrClosed) {
		l.conf.Log.Debug("error broadcasting request", slog.Any("to", addr), slog.Any("error", err))
	}
	return err
}

// unreachable reports whether err means vanilla stops sending to a destination.
func unreachable(err error) bool {
	return slices.ContainsFunc(unreachableErrors, func(target error) bool { return errors.Is(err, target) })
}

// deleteInactiveAddressesLocked forgets peers silent for addressLifetime, as vanilla
// does whenever it updates or reads its address table. addressesMu must be held.
func (l *Listener) deleteInactiveAddressesLocked(now time.Time) {
	maps.DeleteFunc(l.addresses, func(_ uint64, a address) bool {
		return now.Sub(a.t) >= addressLifetime
	})
}

// localNetwork is an address of an up interface.
type localNetwork struct {
	*net.IPNet
	ifIndex   int
	multicast bool // The interface carries multicast.
}

// joinsMulticast6 reports whether the interface can receive requests sent to [ff02::1].
func (n localNetwork) joinsMulticast6() bool {
	return n.multicast && n.IP.To4() == nil && !n.IP.IsLoopback()
}

// sendsMulticast6 reports whether requests go to [ff02::1] on the interface. Like vanilla's, a host with
// only link-local IPv6 sends none.
func (n localNetwork) sendsMulticast6() bool {
	return n.joinsMulticast6() && !n.IP.IsLinkLocalUnicast()
}

// localNetworks returns the addresses of the up interfaces. It uses anet because Android hides them from net.
func localNetworks() []localNetwork {
	interfaces, err := anet.Interfaces()
	if err != nil {
		return nil
	}
	var networks []localNetwork
	for i := range interfaces {
		iface := &interfaces[i]
		if iface.Flags&net.FlagUp == 0 {
			continue
		}
		addrs, err := anet.InterfaceAddrsByInterface(iface)
		if err != nil {
			continue
		}
		for _, addr := range addrs {
			if network, ok := addr.(*net.IPNet); ok {
				networks = append(networks, localNetwork{network, iface.Index, iface.Flags&net.FlagMulticast != 0})
			}
		}
	}
	return networks
}

// broadcastDomain returns port at the broadcast address of every IPv4 network and, if dualStack is set, at
// [ff02::1] on each IPv6 interface. Numeric zones work on Android, where zone names do not resolve.
func broadcastDomain(networks []localNetwork, port int, dualStack bool) []*net.UDPAddr {
	var domain []*net.UDPAddr
	add := func(ip net.IP, zone string) {
		if !slices.ContainsFunc(domain, func(addr *net.UDPAddr) bool { return addr.IP.Equal(ip) && addr.Zone == zone }) {
			domain = append(domain, &net.UDPAddr{IP: ip, Port: port, Zone: zone})
		}
	}
	for _, network := range networks {
		if ip, ok := directedBroadcast(network.IPNet); ok {
			add(ip, "")
		} else if dualStack && network.sendsMulticast6() {
			add(multicast6Group, strconv.Itoa(network.ifIndex))
		}
	}
	return domain
}

// directedBroadcast returns the broadcast address of an IPv4 network. It rejects IPv6 networks, loopback,
// link-local networks and network prefixes below 1.0.0.0, which vanilla does not send on. VMware's virtual
// adapters, which vanilla also skips, stay in: a peer can be behind one, and the send costs nothing.
func directedBroadcast(network *net.IPNet) (net.IP, bool) {
	ip, mask := network.IP.To4(), network.Mask
	if len(mask) == net.IPv6len {
		mask = mask[12:]
	}
	if ip == nil || len(mask) != net.IPv4len || ip.IsLoopback() || ip.IsLinkLocalUnicast() || ip.Mask(mask)[0] == 0 {
		return nil, false
	}
	broadcast := make(net.IP, net.IPv4len)
	for i := range broadcast {
		broadcast[i] = ip[i] | ^mask[i]
	}
	return broadcast, true
}

// multicast6Group is the IPv6 all-nodes link-local multicast group vanilla discovers LAN games on.
var multicast6Group = net.ParseIP("ff02::1")

// addressLifetime is how long vanilla keeps a LAN peer's address after its last response or message.
const addressLifetime = time.Minute

// address encapsulates a mapping for NetherNet IDs and the UDP address responsible for sending
// packets. It is used for signaling a NetherNet network with an ID in [Listener.Signal].
type address struct {
	// networkID is the NetherNet network ID in packets sent from the addr.
	networkID uint64
	// version is the Header.Version of the last packet received from networkID.
	version uint64
	// t is the last timestamp that the packet was received from the addr with networkID.
	t time.Time
	// addr is the UDP address known for sending packets with the networkID.
	addr net.Addr
}

// listenerContext implements [context.Context] for a Listener.
type listenerContext struct{ closed <-chan struct{} }

// Deadline returns the zero [time.Time] and false, indicating that deadlines are not used.
func (listenerContext) Deadline() (zero time.Time, ok bool) {
	return zero, false
}

// Done returns a channel that is closed when the Listener has been closed.
func (ctx listenerContext) Done() <-chan struct{} {
	return ctx.closed
}

// Err returns [net.ErrClosed] if the Listener has been closed. Returns nil otherwise.
func (ctx listenerContext) Err() error {
	select {
	case <-ctx.closed:
		return net.ErrClosed
	default:
		return nil
	}
}

// Value returns nil for any key, as no values are associated with the context.
func (listenerContext) Value(any) any {
	return nil
}
