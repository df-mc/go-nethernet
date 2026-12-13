//go:build go1.25

package discovery

import (
	"bytes"
	"encoding/binary"
	"log/slog"
	"net"
	"slices"
	"strconv"
	"sync"
	"testing"
	"testing/synctest"
	"time"

	"github.com/df-mc/go-nethernet"
)

const (
	testLocalID uint64 = 1
	testPeerID  uint64 = 2
)

var testPeerAddr = &net.UDPAddr{IP: net.IPv4(192, 168, 1, 2), Port: 50000}

// The layout was captured from a 1.26.70 console and BDS 1.26.70.3.
func TestReliablePacketLayout(t *testing.T) {
	want := binary.LittleEndian.AppendUint16(nil, 20+24+32+4)
	want = binary.LittleEndian.AppendUint16(want, 3)
	want = binary.LittleEndian.AppendUint64(want, testLocalID)
	want = binary.LittleEndian.AppendUint64(want, 1)
	want = binary.LittleEndian.AppendUint64(want, testPeerID)
	want = binary.LittleEndian.AppendUint64(want, 0x1122334455667788)
	want = binary.LittleEndian.AppendUint64(want, 5)
	want = binary.LittleEndian.AppendUint16(want, 32+4)
	want = binary.LittleEndian.AppendUint16(want, 2)
	want = binary.LittleEndian.AppendUint64(want, testLocalID)
	want = binary.LittleEndian.AppendUint64(want, 1)
	want = binary.LittleEndian.AppendUint64(want, testPeerID)
	want = binary.LittleEndian.AppendUint32(want, 4)
	want = append(want, "Ping"...)

	pk := ReliablePacket{
		RecipientID: testPeerID,
		Nonce:       0x1122334455667788,
		Sequence:    5,
		SenderID:    testLocalID,
		Message:     MessagePacket{RecipientID: testPeerID, Data: "Ping"},
	}
	if got := marshalPayload(&pk, testLocalID); !bytes.Equal(got, want) {
		t.Fatalf("payload = %x, want %x", got, want)
	}
	got, _, err := Unmarshal(sealPayload(want))
	if err != nil {
		t.Fatalf("Unmarshal: %v", err)
	}
	if r, ok := got.(*ReliablePacket); !ok || *r != pk {
		t.Fatalf("Unmarshal = %+v, want %+v", got, pk)
	}
}

func TestReliablePacketRejectsInvalidEncapsulatedPacket(t *testing.T) {
	message := marshalPayload(&MessagePacket{RecipientID: testLocalID, Data: "Ping"}, testPeerID)
	for _, tt := range []struct {
		name  string
		inner []byte
	}{
		{name: "reliable packet", inner: marshalPayload(&ReliablePacket{Sequence: 1}, testPeerID)},
		{name: "shorter than declared", inner: message[:len(message)-1]},
	} {
		t.Run(tt.name, func(t *testing.T) {
			_, _, err := Unmarshal(rawPacket(IDReliablePacket, func(body *bytes.Buffer) {
				body.Write(make([]byte, 24))
				body.Write(tt.inner)
			}))
			if err == nil {
				t.Fatal("Unmarshal accepted the packet")
			}
		})
	}
}

// Peers older than 1.26.70 drop a ReliablePacket, so they must keep getting a single MessagePacket.
func TestSignalSendsOldPeerSingleMessage(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		l, conn := newReliableTestListener()
		defer close(l.closed)
		hearFromPeer(t, l, 0)
		signalPeer(t, l)
		time.Sleep(time.Minute)
		synctest.Wait()
		if len(conn.sent) != 1 {
			t.Fatalf("sent %d packets, want 1", len(conn.sent))
		}
		if _, ok := conn.sent[0].pk.(*MessagePacket); !ok {
			t.Fatalf("sent %T, want *MessagePacket", conn.sent[0].pk)
		}
	})
}

func TestSignalRepeatsReliablePacketAtVanillaIntervals(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		l, conn := newReliableTestListener()
		defer close(l.closed)
		hearFromPeer(t, l, discoveryVersion)
		start := time.Now()
		signalPeer(t, l)
		time.Sleep(time.Minute)
		synctest.Wait()

		var at []int64
		for _, s := range conn.sent {
			at = append(at, s.t.Sub(start).Milliseconds())
			pk, ok := s.pk.(*ReliablePacket)
			if !ok || pk.Nonce != l.nonce || pk.Sequence != 1 {
				t.Fatalf("sent %+v, want the reliable packet with sequence 1", s.pk)
			}
		}
		if want := []int64{0, 100, 300, 700, 1200, 1700, 2200, 2700}; !slices.Equal(at, want) {
			t.Fatalf("sent at %v ms, want %v", at, want)
		}
		l.pending.Range(func(k, _ any) bool {
			t.Fatalf("%+v still pending after giving up", k)
			return false
		})
	})
}

func TestAcknowledgementStopsRepeats(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		l, conn := newReliableTestListener()
		defer close(l.closed)
		hearFromPeer(t, l, discoveryVersion)
		signalPeer(t, l)
		time.Sleep(150 * time.Millisecond)

		ack := Marshal(&AcknowledgementPacket{RecipientID: testLocalID, Nonce: l.nonce, Sequence: 1}, testPeerID)
		for range 2 {
			if err := l.handlePacket(ack, testPeerAddr); err != nil {
				t.Fatalf("handlePacket(acknowledgement): %v", err)
			}
		}
		time.Sleep(time.Minute)
		synctest.Wait()
		if len(conn.sent) != 2 {
			t.Fatalf("sent %d packets, want the 2 before the acknowledgement", len(conn.sent))
		}
	})
}

func TestReliablePacketIsAcknowledgedEachTimeAndDeliveredOnce(t *testing.T) {
	l, conn := newReliableTestListener()
	recorder := newSignalRecorder()
	defer l.Notify(recorder)()

	signal := &nethernet.Signal{Type: nethernet.SignalTypeOffer, ConnectionID: 42, Data: "offer"}
	b := Marshal(&ReliablePacket{
		RecipientID: testLocalID,
		Nonce:       7,
		Sequence:    1,
		SenderID:    testPeerID,
		Message:     MessagePacket{RecipientID: testLocalID, Data: signal.String()},
	}, testPeerID)
	for range 2 {
		if err := l.handlePacket(b, testPeerAddr); err != nil {
			t.Fatalf("handlePacket: %v", err)
		}
	}
	if len(conn.sent) != 2 {
		t.Fatalf("sent %d packets, want 2 acknowledgements", len(conn.sent))
	}
	want := AcknowledgementPacket{RecipientID: testPeerID, Nonce: 7, Sequence: 1}
	for _, s := range conn.sent {
		if ack, ok := s.pk.(*AcknowledgementPacket); !ok || *ack != want {
			t.Fatalf("sent %+v, want %+v", s.pk, want)
		}
	}
	if len(recorder.signals) != 1 {
		t.Fatalf("delivered %d signals, want 1", len(recorder.signals))
	}
	assertSignalReceived(t, recorder, signal, testPeerID)
}

func TestFullReceivedListKeepsAcceptingOtherPeers(t *testing.T) {
	l, conn := newReliableTestListener()
	const floodID uint64 = 3
	for sequence := range uint64(maxReceived) {
		flood := &ReliablePacket{RecipientID: testLocalID, Sequence: sequence + 1, SenderID: floodID}
		if err := l.handlePacket(Marshal(flood, floodID), testPeerAddr); err != nil {
			t.Fatalf("handlePacket(flood): %v", err)
		}
	}
	conn.sent = nil
	recorder := newSignalRecorder()
	defer l.Notify(recorder)()

	signal := &nethernet.Signal{Type: nethernet.SignalTypeOffer, ConnectionID: 42, Data: "offer"}
	b := Marshal(&ReliablePacket{
		RecipientID: testLocalID,
		Sequence:    1,
		SenderID:    testPeerID,
		Message:     MessagePacket{RecipientID: testLocalID, Data: signal.String()},
	}, testPeerID)
	for range 2 {
		if err := l.handlePacket(b, testPeerAddr); err != nil {
			t.Fatalf("handlePacket: %v", err)
		}
	}
	if len(conn.sent) != 2 || len(recorder.signals) != 1 {
		t.Fatalf("sent %d acknowledgements and delivered %d signals, want 2 and 1", len(conn.sent), len(recorder.signals))
	}
	assertSignalReceived(t, recorder, signal, testPeerID)
	if len(l.received) != maxReceived {
		t.Fatalf("remembered %d packets, want %d", len(l.received), maxReceived)
	}
}

// Vanilla neither acknowledges nor delivers version 0 and sequence 0.
func TestInvalidReliablePacketIsNotAcknowledged(t *testing.T) {
	for _, tt := range []struct {
		name                        string
		version, sequence, senderID uint64
	}{
		{name: "version", version: 0, sequence: 1, senderID: testPeerID},
		{name: "sequence", version: 1, sequence: 0, senderID: testPeerID},
		{name: "sender", version: 1, sequence: 1, senderID: 3},
	} {
		t.Run(tt.name, func(t *testing.T) {
			l, conn := newReliableTestListener()
			payload := marshalPayload(&ReliablePacket{
				RecipientID: testLocalID,
				Sequence:    tt.sequence,
				SenderID:    tt.senderID,
				Message:     MessagePacket{RecipientID: testLocalID, Data: "Ping"},
			}, testPeerID)
			binary.LittleEndian.PutUint64(payload[12:], tt.version)
			if err := l.handlePacket(sealPayload(payload), testPeerAddr); err == nil {
				t.Fatal("handlePacket accepted the packet")
			}
			if len(conn.sent) != 0 {
				t.Fatalf("sent %+v, want nothing", conn.sent[0].pk)
			}
		})
	}
}

// recordConn records the packets written to it and when.
type recordConn struct {
	net.PacketConn
	mu   sync.Mutex
	sent []sentPacket
}

type sentPacket struct {
	pk Packet
	t  time.Time
}

func (c *recordConn) WriteTo(b []byte, _ net.Addr) (int, error) {
	pk, _, err := Unmarshal(b)
	if err != nil {
		return 0, err
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	c.sent = append(c.sent, sentPacket{pk: pk, t: time.Now()})
	return len(b), nil
}

func newReliableTestListener() (*Listener, *recordConn) {
	conn := &recordConn{}
	return &Listener{
		conn:      conn,
		conf:      ListenConfig{NetworkID: testLocalID, Log: slog.New(slog.DiscardHandler)},
		addresses: make(map[uint64]address),
		notifiers: make(map[uint32]nethernet.Notifier),
		nonce:     9,
		received:  make(map[reliableKey]time.Time),
		closed:    make(chan struct{}),
	}, conn
}

// hearFromPeer makes the Listener receive a message from the peer with the header version.
func hearFromPeer(t *testing.T, l *Listener, version uint64) {
	t.Helper()
	payload := marshalPayload(&MessagePacket{RecipientID: testLocalID, Data: "Ping"}, testPeerID)
	binary.LittleEndian.PutUint64(payload[12:], version)
	if err := l.handlePacket(sealPayload(payload), testPeerAddr); err != nil {
		t.Fatalf("handlePacket: %v", err)
	}
}

func signalPeer(t *testing.T, l *Listener) {
	t.Helper()
	if err := l.Signal(t.Context(), &nethernet.Signal{
		Type:         nethernet.SignalTypeAnswer,
		ConnectionID: 42,
		Data:         "answer",
		NetworkID:    strconv.FormatUint(testPeerID, 10),
	}); err != nil {
		t.Fatalf("Signal: %v", err)
	}
}
