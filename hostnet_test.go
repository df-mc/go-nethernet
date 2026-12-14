package nethernet

import (
	"context"
	"encoding/binary"
	"fmt"
	"net"
	"net/netip"
	"reflect"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/pion/ice/v5"
	"github.com/pion/transport/v5"
	"github.com/pion/webrtc/v5"
)

const running = net.FlagUp | net.FlagRunning

// Windows reports anycast addresses without a prefix length.
func testInterface(t *testing.T, name string, flags net.Flags, cidrs ...string) *transport.Interface {
	t.Helper()
	ifc := transport.NewInterface(net.Interface{Name: name, Flags: flags})
	for _, cidr := range cidrs {
		if !strings.Contains(cidr, "/") {
			ifc.AddAddress(&net.IPAddr{IP: net.ParseIP(cidr)})
			continue
		}
		ip, ipNet, err := net.ParseCIDR(cidr)
		if err != nil {
			t.Fatal(err)
		}
		ifc.AddAddress(&net.IPNet{IP: ip, Mask: ipNet.Mask})
	}
	return ifc
}

// hostAddresses lists the addresses of ifaces as "interface address", sorted.
func hostAddresses(ifaces []*transport.Interface) []string {
	listed := []string{}
	for _, ifc := range ifaces {
		addrs, _ := ifc.Addrs()
		for _, addr := range addrs {
			ip, _, _ := strings.Cut(addr.String(), "/")
			listed = append(listed, ifc.Name+" "+ip)
		}
	}
	slices.Sort(listed)
	return listed
}

// Each case names the addresses that must stay; a route that works must not be dropped with the dead ones.
func TestHostInterfaces(t *testing.T) {
	const (
		macGlobal     = "2001:db8:1:2:21c:91ff:fe5e:7d10"
		privateGlobal = "2001:db8:1:2:8d4f:6a1b:22c9:5e03"
		macLocal      = "fd12:3456:789a:1:21c:91ff:fe5e:7d10"
		privateLocal  = "fd12:3456:789a:1:8d4f:6a1b:22c9:5e03"
		linkLocal     = "fe80::8d4f:6a1b:22c9:5e03"
	)
	for name, test := range map[string]struct {
		all  []*transport.Interface
		want []string
	}{
		"stopped bridge": {
			[]*transport.Interface{testInterface(t, "bridge100", net.FlagUp, "192.168.64.1/24", "fd00:64::1/64")},
			[]string{},
		},
		"virtual machine adapters": {
			[]*transport.Interface{
				testInterface(t, "vmnet8", running, "172.16.80.1/24"),
				testInterface(t, "vnic0", running, "10.211.55.2/24"),
				testInterface(t, "vboxnet0", running, "192.168.56.1/24"),
				testInterface(t, "VMware Network Adapter VMnet8", running, "192.168.80.1/24"),
			},
			[]string{},
		},
		"Windows VirtualBox host-only adapter": {
			[]*transport.Interface{testInterface(t, "VirtualBox Host-Only Network #2", running, "192.168.57.1/24")},
			[]string{"VirtualBox Host-Only Network #2 192.168.57.1"},
		},
		"anycast address": {
			[]*transport.Interface{testInterface(t, "Ethernet", running, "192.168.1.20/24", "2001:db8:1:2::")},
			[]string{"Ethernet 192.168.1.20", "Ethernet 2001:db8:1:2::"},
		},
		"this-network IPv4": {
			[]*transport.Interface{testInterface(t, "en0", running, "0.0.0.5/8", "192.168.1.20/24")},
			[]string{"en0 192.168.1.20"},
		},
		"LAN, VPN and loopback": {
			[]*transport.Interface{
				testInterface(t, "lo0", running|net.FlagLoopback, "127.0.0.1/8", "::1/128"),
				testInterface(t, "en0", running, "192.168.1.20/24", privateGlobal+"/64"),
				testInterface(t, "utun4", running|net.FlagPointToPoint, "100.64.0.7/32", "fd7a:115c:a1e0::7/48"),
			},
			[]string{"en0 192.168.1.20", "en0 " + privateGlobal, "lo0 127.0.0.1", "lo0 ::1", "utun4 100.64.0.7", "utun4 fd7a:115c:a1e0::7"},
		},
		"MAC-derived beside a private address of its prefix": {
			[]*transport.Interface{testInterface(t, "en0", running, macGlobal+"/64", privateGlobal+"/64")},
			[]string{"en0 " + privateGlobal},
		},
		"MAC-derived as the only address of its prefix": {
			[]*transport.Interface{testInterface(t, "en0", running, macGlobal+"/64", linkLocal+"/64", privateLocal+"/64")},
			[]string{"en0 " + privateLocal, "en0 " + linkLocal},
		},
		"MAC-derived as the only address of the interface": {
			[]*transport.Interface{
				testInterface(t, "en0", running, macGlobal+"/64"),
				testInterface(t, "en1", running, "192.168.1.20/24", privateGlobal+"/64"),
			},
			[]string{"en1 192.168.1.20", "en1 " + privateGlobal},
		},
		"MAC-derived in every prefix": {
			[]*transport.Interface{testInterface(t, "en0", running, "192.168.1.20/24", macGlobal+"/64", macLocal+"/64", "fe80::21c:91ff:fe5e:7d10/64")},
			[]string{"en0 192.168.1.20"},
		},
		"locally administered MAC": {
			[]*transport.Interface{testInterface(t, "en0", running, "2001:db8:1:2:1c:91ff:fe5e:7d10/64", privateGlobal+"/64")},
			[]string{"en0 2001:db8:1:2:1c:91ff:fe5e:7d10", "en0 " + privateGlobal},
		},
	} {
		slices.Sort(test.want)
		if got := hostAddresses(hostInterfaces(test.all)); !slices.Equal(got, test.want) {
			t.Errorf("%s: kept %q, want %q", name, got, test.want)
		}
	}
}

// listedNet stands in for a machine with the interfaces in all. Their addresses are not local, so a socket
// for one of them binds to loopback.
type listedNet struct {
	hostNet
	all []*transport.Interface
}

func (n *listedNet) Interfaces() ([]*transport.Interface, error) { return hostInterfaces(n.all), nil }

func (n *listedNet) ListenUDP(network string, addr *net.UDPAddr) (transport.UDPConn, error) {
	if len(addr.IP) != 0 {
		network, addr = "udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)}
	}
	return n.hostNet.ListenUDP(network, addr)
}

// stunProbes answers every STUN request sent to the returned address with an error, and counts the local
// sockets that sent each request type.
func stunProbes(t *testing.T) (server string, sockets func(requestType uint16) int) {
	t.Helper()
	conn, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = conn.Close() })

	var mu sync.Mutex
	seen := map[uint16]map[string]bool{}
	go func() {
		b := make([]byte, 1500)
		for {
			n, from, err := conn.ReadFromUDP(b)
			if err != nil {
				return
			}
			if n < 20 {
				continue
			}
			requestType := binary.BigEndian.Uint16(b)
			mu.Lock()
			if seen[requestType] == nil {
				seen[requestType] = map[string]bool{}
			}
			seen[requestType][from.String()] = true
			mu.Unlock()
			// The error response of the request, to its transaction, carrying ERROR-CODE 400.
			reply := append([]byte{b[0] | 0x01, b[1] | 0x10, 0, 8}, b[4:20]...)
			_, _ = conn.WriteToUDP(append(reply, 0, 9, 0, 4, 0, 0, 4, 0), from)
		}
	}()
	return conn.LocalAddr().String(), func(requestType uint16) int {
		mu.Lock()
		defer mu.Unlock()
		return len(seen[requestType])
	}
}

// A machine with many adapters offers only its working routes, and asks each STUN and TURN server once, not
// once per address.
func TestGatherOnManyAdapters(t *testing.T) {
	all := []*transport.Interface{
		testInterface(t, "en0", running, "192.168.1.20/24", "2001:db8:1:2:8d4f:6a1b:22c9:5e03/64", "2001:db8:1:2:21c:91ff:fe5e:7d10/64", "0.0.0.5/8"),
		// MAC-derived addresses with no other address in their prefix, or on their adapter.
		testInterface(t, "en1", running, "2001:db8:5:6:21c:91ff:fe5e:7d11/64"),
		testInterface(t, "en2", running, "10.0.0.9/24", "fd12:3456:789a:1:21c:91ff:fe5e:7d12/64"),
		testInterface(t, "utun4", running|net.FlagPointToPoint, "100.64.0.7/32", "fd7a:115c:a1e0::7/48"),
		testInterface(t, "vmnet8", running, "172.16.80.1/24"),
		testInterface(t, "vboxnet0", running, "192.168.56.1/24"),
	}
	for i := range 16 {
		all = append(all, testInterface(t, fmt.Sprintf("bridge%d", 100+i), net.FlagUp, fmt.Sprintf("172.%d.0.1/16", 18+i), fmt.Sprintf("fd00:%d::1/64", 18+i)))
	}
	want := []string{"10.0.0.9", "100.64.0.7", "192.168.1.20", "2001:db8:1:2:8d4f:6a1b:22c9:5e03", "fd7a:115c:a1e0::7"}

	server, sockets := stunProbes(t)
	settings := NewSettingEngine()
	settings.SetNet(&listedNet{all: all})
	settings.SetICEMulticastDNSMode(ice.MulticastDNSModeDisabled)
	gatherer, err := webrtc.NewAPI(webrtc.WithSettingEngine(settings)).NewICEGatherer(webrtc.ICEGatherOptions{
		ICEServers: []webrtc.ICEServer{{URLs: []string{"stun:" + server, "turn:" + server + "?transport=udp"}, Username: "user", Credential: "password"}},
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = gatherer.Close() })

	var hosts []string
	done := make(chan struct{})
	gatherer.OnLocalCandidate(func(candidate *webrtc.ICECandidate) {
		switch {
		case candidate == nil:
			close(done)
		case candidate.Typ == webrtc.ICECandidateTypeHost:
			hosts = append(hosts, candidate.Address)
		}
	})
	if err := gatherer.Gather(); err != nil {
		t.Fatal(err)
	}
	select {
	case <-done:
	case <-time.After(30 * time.Second):
		t.Fatal("gathering did not complete")
	}

	slices.Sort(hosts)
	if !slices.Equal(hosts, want) {
		t.Errorf("host candidates = %q, want %q", hosts, want)
	}
	// Both server URLs are asked for a server-reflexive address, and the TURN one for a relay.
	const bindingRequest, allocateRequest = 0x0001, 0x0003
	if binding, allocate := sockets(bindingRequest), sockets(allocateRequest); binding != 2 || allocate != 1 {
		t.Errorf("%d sockets sent a Binding request and %d an Allocate request, want 2 and 1", binding, allocate)
	}
}

// The default network lists the machine's interfaces as they are at each call.
func TestHostNetReadsSystemInterfaces(t *testing.T) {
	settings := NewSettingEngine()
	if field := reflect.ValueOf(settings).FieldByName("net"); !field.IsValid() || field.IsNil() || field.Elem().Type() != reflect.TypeOf(&hostNet{}) {
		t.Fatal("NewSettingEngine() does not gather through hostNet")
	}

	system, err := net.Interfaces()
	if err != nil {
		t.Fatal(err)
	}
	all := make([]*transport.Interface, len(system))
	for i, ifc := range system {
		all[i] = transport.NewInterface(ifc)
		addrs, err := ifc.Addrs()
		if err != nil {
			t.Fatal(err)
		}
		for _, addr := range addrs {
			all[i].AddAddress(addr)
		}
	}
	n := &hostNet{}
	listed, err := n.Interfaces()
	if err != nil {
		t.Fatal(err)
	}
	if got, want := hostAddresses(listed), hostAddresses(hostInterfaces(all)); len(got) == 0 || !slices.Equal(got, want) {
		t.Fatalf("Interfaces() lists %q, want %q", got, want)
	}
}

// stunMapped answers every STUN Binding request sent to the returned URL with mapped as the address it saw.
// It listens on IPv4, so a test needs no IPv6 route to be told of an IPv6 address.
func stunMapped(t *testing.T, mapped netip.AddrPort) string {
	t.Helper()
	conn, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = conn.Close() })
	go func() {
		b := make([]byte, 1500)
		for {
			n, from, err := conn.ReadFromUDP(b)
			if err != nil {
				return
			}
			if n < 20 {
				continue
			}
			// The success response of the request, to its transaction, carrying an IPv6 XOR-MAPPED-ADDRESS.
			reply := append([]byte{0x01, 0x01, 0, 24}, b[4:20]...)
			reply = binary.BigEndian.AppendUint16(append(reply, 0, 0x20, 0, 20, 0, 2), mapped.Port()^0x2112)
			for i, octet := range mapped.Addr().As16() {
				reply = append(reply, octet^b[4+i])
			}
			_, _ = conn.WriteToUDP(reply, from)
		}
	}()
	return "stun:" + conn.LocalAddr().String()
}

// stunSignaling names a STUN server to its end of a memorySignaling pair and keeps the data that end signals.
type stunSignaling struct {
	*memorySignaling
	url  string
	mu   sync.Mutex
	sent []string
}

func (s *stunSignaling) Credentials(context.Context) (*Credentials, error) {
	return &Credentials{ICEServers: []ICEServer{{URLs: []string{s.url}}}}, nil
}

func (s *stunSignaling) Signal(ctx context.Context, signal *Signal) error {
	s.mu.Lock()
	s.sent = append(s.sent, signal.Type+" "+signal.Data)
	s.mu.Unlock()
	return s.memorySignaling.Signal(ctx, signal)
}

// data returns every signal sent so far, one after another.
func (s *stunSignaling) data() string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return strings.Join(s.sent, "\n")
}

// gatheredSrflx waits for conn to finish gathering and reports whether it gathered a server-reflexive
// candidate with the given address.
func gatheredSrflx(t *testing.T, conn *Conn, address string) bool {
	t.Helper()
	for deadline := time.Now().Add(10 * time.Second); conn.gatherer.State() != webrtc.ICEGathererStateComplete; time.Sleep(5 * time.Millisecond) {
		if time.Now().After(deadline) {
			t.Fatal("gathering did not complete")
		}
	}
	return slices.ContainsFunc(conn.LocalAddr().(*Addr).Candidates, func(c webrtc.ICECandidate) bool {
		return c.Typ == webrtc.ICECandidateTypeSrflx && c.Address == address
	})
}

// The address a STUN server saw is signaled in the offer, the answer and the trickled candidates, unless it is
// MAC-derived. The gatherer reports it either way, and the connection opens.
func TestSTUNResultSignaledUnlessMACDerived(t *testing.T) {
	for address, signaled := range map[string]bool{
		"2001:db8:5:6:21c:91ff:fe5e:7d11":  false,
		"2001:db8:5:6:1c:91ff:fe5e:7d11":   true, // Of a locally administered MAC.
		"2001:db8:5:6:8d4f:6a1b:22c9:5e03": true,
	} {
		for _, bundled := range []bool{false, true} {
			url := stunMapped(t, netip.AddrPortFrom(netip.MustParseAddr(address), 40000))
			c, s := newMemorySignalingPair("1", "2")
			client, server := &stunSignaling{memorySignaling: c, url: url}, &stunSignaling{memorySignaling: s, url: url}
			l, err := (ListenConfig{DisableTrickleICE: bundled, AllowAnonymous: true}).Listen(server)
			if err != nil {
				t.Fatal(err)
			}
			accepted := make(chan *Conn, 1)
			go func() {
				if conn, err := l.Accept(); err == nil {
					accepted <- conn.(*Conn)
				}
			}()
			ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
			dialed, err := (Dialer{DisableTrickleICE: bundled}).DialContext(ctx, "2", client)
			if err != nil {
				t.Fatalf("%s bundled=%v: DialContext() error = %v", address, bundled, err)
			}
			var listened *Conn
			select {
			case listened = <-accepted:
			case <-ctx.Done():
				t.Fatalf("%s bundled=%v: Accept() timed out", address, bundled)
			}
			if !gatheredSrflx(t, dialed, address) || !gatheredSrflx(t, listened, address) {
				t.Errorf("%s bundled=%v: the gatherers do not report the server-reflexive candidate", address, bundled)
			}
			// Every candidate is gathered by now, and a trickled one is signaled far within this bound.
			time.Sleep(100 * time.Millisecond)

			for side, signaling := range map[string]*stunSignaling{"dialer": client, "listener": server} {
				data := signaling.data()
				if !strings.Contains(data, "typ host") {
					t.Errorf("%s bundled=%v: the %s signaled no host candidate", address, bundled, side)
				}
				if got := strings.Count(data, " "+address+" ") == 1; got != signaled {
					t.Errorf("%s bundled=%v: the %s signaled the address = %v, want %v", address, bundled, side, got, signaled)
				}
			}
			cancel()
			_ = dialed.Close()
			_ = l.Close()
			c.close()
			s.close()
		}
	}
}

// A listener that bundles its candidates still answers when all it gathered is a MAC-derived address a STUN
// server saw, and the answer does not name it.
func TestListenerAnswersWithoutMACDerivedSTUNResult(t *testing.T) {
	const address = "2001:db8:5:6:21c:91ff:fe5e:7d11"
	c, s := newMemorySignalingPair("1", "2")
	defer c.close()
	defer s.close()
	server := &stunSignaling{memorySignaling: s, url: stunMapped(t, netip.AddrPortFrom(netip.MustParseAddr(address), 40000))}

	// A machine with no usable interface gathers no host candidate.
	settings := NewSettingEngine()
	settings.SetNet(&listedNet{})
	settings.SetICEMulticastDNSMode(ice.MulticastDNSModeDisabled)
	l, err := (ListenConfig{API: webrtc.NewAPI(webrtc.WithSettingEngine(settings)), DisableTrickleICE: true, AllowAnonymous: true}).Listen(server)
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()

	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	done := make(chan struct{})
	go func() {
		defer close(done)
		_, _ = (Dialer{}).DialContext(ctx, "2", c)
	}()
	for server.data() == "" && ctx.Err() == nil {
		time.Sleep(5 * time.Millisecond)
	}
	cancel()
	<-done
	if data := server.data(); !strings.HasPrefix(data, SignalTypeAnswer+" ") || strings.Contains(data, address) {
		kind, _, _ := strings.Cut(data, " ")
		t.Fatalf("listener signaled %s, naming the address = %v, want %s without it", kind, strings.Contains(data, address), SignalTypeAnswer)
	}
}
