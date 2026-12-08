package discovery

import (
	"errors"
	"fmt"
	"log/slog"
	"maps"
	"net"
	"time"
)

// reliableKey identifies a ReliablePacket exchanged with a peer.
type reliableKey struct {
	// peerID is the network ID of the peer.
	peerID uint64
	// nonce and sequence are those of the ReliablePacket.
	nonce, sequence uint64
}

// resendDelays are the times vanilla waits for an acknowledgement before each repeat of a
// ReliablePacket. It gives up after the last repeat.
var resendDelays = [...]time.Duration{
	100 * time.Millisecond,
	200 * time.Millisecond,
	400 * time.Millisecond,
	500 * time.Millisecond,
	500 * time.Millisecond,
	500 * time.Millisecond,
	500 * time.Millisecond,
}

const (
	// receivedLifetime is how long a received ReliablePacket is remembered to recognise its
	// repeats. It is well above the sum of resendDelays.
	receivedLifetime = 15 * time.Second
	// maxReceived limits how many received packets are remembered at once.
	maxReceived = 1024
)

// writeReliable sends the message in a ReliablePacket. Like vanilla, it does not wait for the
// acknowledgement: the packet is repeated in the background until the peer acknowledges it.
func (l *Listener) writeReliable(msg *MessagePacket, addr net.Addr) error {
	k := reliableKey{peerID: msg.RecipientID, nonce: l.nonce, sequence: l.sequence.Add(1)}
	b := Marshal(&ReliablePacket{
		RecipientID: msg.RecipientID,
		Nonce:       k.nonce,
		Sequence:    k.sequence,
		SenderID:    l.conf.NetworkID,
		Message:     *msg,
	}, l.conf.NetworkID)

	acknowledged := make(chan struct{})
	l.reliableMu.Lock()
	l.pending[k] = acknowledged
	l.reliableMu.Unlock()

	if _, err := l.conn.WriteTo(b, addr); err != nil {
		l.forget(k)
		return err
	}
	go l.resend(k, b, addr, acknowledged)
	return nil
}

// resend repeats an encoded ReliablePacket after each of resendDelays until it is acknowledged.
func (l *Listener) resend(k reliableKey, b []byte, addr net.Addr, acknowledged <-chan struct{}) {
	defer l.forget(k)
	for _, delay := range resendDelays {
		select {
		case <-acknowledged:
			return
		case <-l.closed:
			return
		case <-time.After(delay):
			_, _ = l.conn.WriteTo(b, addr)
		}
	}
}

// forget stops expecting an acknowledgement for the key.
func (l *Listener) forget(k reliableKey) {
	l.reliableMu.Lock()
	delete(l.pending, k)
	l.reliableMu.Unlock()
}

// handleReliable acknowledges a ReliablePacket and handles its message the first time it arrives.
func (l *Listener) handleReliable(pk *ReliablePacket, h Header, addr net.Addr) error {
	if pk.RecipientID != l.conf.NetworkID {
		return nil
	}
	if h.Version == 0 || pk.Sequence == 0 {
		return fmt.Errorf("invalid reliable packet: version %d, sequence %d", h.Version, pk.Sequence)
	}
	if pk.SenderID != h.SenderID {
		return fmt.Errorf("encapsulated sender ID %d does not match %d", pk.SenderID, h.SenderID)
	}
	first, err := l.receive(reliableKey{peerID: h.SenderID, nonce: pk.Nonce, sequence: pk.Sequence}, time.Now())
	if err != nil {
		return err
	}
	if err := l.write(&AcknowledgementPacket{
		RecipientID: h.SenderID,
		Nonce:       pk.Nonce,
		Sequence:    pk.Sequence,
	}, addr); err != nil {
		// The message is still handled, as its repeats are only acknowledged.
		l.conf.Log.Error("error acknowledging reliable packet", slog.Any("error", err), "to", addr)
	}
	if !first {
		return nil
	}
	return l.handleMessage(&pk.Message, h.SenderID)
}

// receive remembers a ReliablePacket that arrived at now and reports whether it is the first with its key.
func (l *Listener) receive(k reliableKey, now time.Time) (first bool, err error) {
	l.reliableMu.Lock()
	defer l.reliableMu.Unlock()
	maps.DeleteFunc(l.received, func(_ reliableKey, t time.Time) bool {
		return now.Sub(t) > receivedLifetime
	})
	if _, ok := l.received[k]; ok {
		return false, nil
	}
	if len(l.received) >= maxReceived {
		return false, errors.New("too many reliable packets received")
	}
	l.received[k] = now
	return true, nil
}

// handleAcknowledgement stops repeating the ReliablePacket that was acknowledged.
// A repeat is acknowledged too, so an unknown key is not an error.
func (l *Listener) handleAcknowledgement(pk *AcknowledgementPacket, senderID uint64) {
	if pk.RecipientID != l.conf.NetworkID {
		return
	}
	k := reliableKey{peerID: senderID, nonce: pk.Nonce, sequence: pk.Sequence}
	l.reliableMu.Lock()
	defer l.reliableMu.Unlock()
	if acknowledged, ok := l.pending[k]; ok {
		close(acknowledged)
		delete(l.pending, k)
	}
}
