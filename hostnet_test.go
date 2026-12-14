package nethernet

import (
	"encoding/binary"
	"errors"
	"fmt"
	"net"
	"reflect"
	"slices"
	"sync"
	"testing"
	"time"

	"github.com/pion/ice/v5"
	"github.com/pion/transport/v5"
	"github.com/pion/webrtc/v5"
)

const running = net.FlagUp | net.FlagRunning

// testInterface returns an interface holding the addresses in CIDR notation.
func testInterface(t *testing.T, name string, flags net.Flags, cidrs ...string) *transport.Interface {
	t.Helper()
	ifc := transport.NewInterface(net.Interface{Name: name, Flags: flags})
	for _, cidr := range cidrs {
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
			listed = append(listed, ifc.Name+" "+addrIP(addr).String())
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
			},
			[]string{},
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
		// An address of another prefix does not reach what the MAC-derived one does.
		"MAC-derived as the only global address": {
			[]*transport.Interface{testInterface(t, "en0", running, macGlobal+"/64", linkLocal+"/64", privateLocal+"/64")},
			[]string{"en0 " + macGlobal, "en0 " + privateLocal, "en0 " + linkLocal},
		},
		"MAC-derived beside a global address of another prefix": {
			[]*transport.Interface{testInterface(t, "eth0", running, "2001:db8:2017:1:1223:45ff:fe67:8990/64", "2001:db8:3027:8::5/64")},
			[]string{"eth0 2001:db8:2017:1:1223:45ff:fe67:8990", "eth0 2001:db8:3027:8::5"},
		},
		"MAC-derived replaced in one prefix only": {
			[]*transport.Interface{testInterface(t, "en0", running, macGlobal+"/64", macLocal+"/64", privateLocal+"/64")},
			[]string{"en0 " + macGlobal, "en0 " + privateLocal},
		},
		"private address of its prefix on another adapter": {
			[]*transport.Interface{
				testInterface(t, "en0", running, macGlobal+"/64"),
				testInterface(t, "en1", running, privateGlobal+"/64"),
				testInterface(t, "lo0", running|net.FlagLoopback, "::1/128"),
			},
			[]string{"en0 " + macGlobal, "en1 " + privateGlobal, "lo0 ::1"},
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
		testInterface(t, "utun4", running|net.FlagPointToPoint, "100.64.0.7/32", "fd7a:115c:a1e0::7/48"),
		testInterface(t, "vmnet8", running, "172.16.80.1/24"),
		testInterface(t, "vboxnet0", running, "192.168.56.1/24"),
	}
	for i := range 16 {
		all = append(all, testInterface(t, fmt.Sprintf("bridge%d", 100+i), net.FlagUp, fmt.Sprintf("172.%d.0.1/16", 18+i), fmt.Sprintf("fd00:%d::1/64", 18+i)))
	}
	want := []string{"100.64.0.7", "192.168.1.20", "2001:db8:1:2:8d4f:6a1b:22c9:5e03", "fd7a:115c:a1e0::7"}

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

// The default network lists the machine's interfaces as they are at each call, and finds the same ones by
// name and index.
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

	for _, ifc := range listed {
		byName, err := n.InterfaceByName(ifc.Name)
		if err != nil || byName.Index != ifc.Index {
			t.Errorf("InterfaceByName(%q) = %v, %v, want index %d", ifc.Name, byName, err, ifc.Index)
		}
		byIndex, err := n.InterfaceByIndex(ifc.Index)
		if err != nil || byIndex.Name != ifc.Name {
			t.Errorf("InterfaceByIndex(%d) = %v, %v, want %q", ifc.Index, byIndex, err, ifc.Name)
		}
	}
	if _, err := n.InterfaceByName("nethernet-missing"); !errors.Is(err, transport.ErrInterfaceNotFound) {
		t.Errorf("InterfaceByName of a missing interface: error = %v, want %v", err, transport.ErrInterfaceNotFound)
	}
}
