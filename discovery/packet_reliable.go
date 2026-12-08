package discovery

import (
	"encoding/binary"
	"fmt"
	"io"
)

// ReliablePacket is sent by both server and client since 1.26.70 to deliver a MessagePacket reliably.
// The sender repeats it until the recipient answers with an AcknowledgementPacket holding the same
// Nonce and Sequence.
type ReliablePacket struct {
	// RecipientID is the network ID of the recipient.
	RecipientID uint64
	// Nonce is a random number the sender uses for all of its packets.
	Nonce uint64
	// Sequence numbers the packets of a sender, starting from 1. Vanilla ignores packets where it is 0.
	Sequence uint64
	// SenderID is the network ID in the Header of the encapsulated Message.
	SenderID uint64
	// Message is the encapsulated packet, which contains the actual data used for signaling.
	Message MessagePacket
}

// ID ...
func (*ReliablePacket) ID() uint16 { return IDReliablePacket }

// Read ...
func (pk *ReliablePacket) Read(r io.Reader) error {
	if err := binary.Read(r, binary.LittleEndian, &pk.RecipientID); err != nil {
		return fmt.Errorf("read recipient ID: %w", err)
	}
	if err := binary.Read(r, binary.LittleEndian, &pk.Nonce); err != nil {
		return fmt.Errorf("read nonce: %w", err)
	}
	if err := binary.Read(r, binary.LittleEndian, &pk.Sequence); err != nil {
		return fmt.Errorf("read sequence: %w", err)
	}
	payload, err := io.ReadAll(r)
	if err != nil {
		return fmt.Errorf("read encapsulated packet: %w", err)
	}
	h, body, err := readPayload(payload)
	if err != nil {
		return fmt.Errorf("read encapsulated packet: %w", err)
	}
	if h.PacketID != IDMessagePacket {
		return fmt.Errorf("unexpected encapsulated packet ID: %d", h.PacketID)
	}
	pk.SenderID = h.SenderID
	if err := pk.Message.Read(body); err != nil {
		return fmt.Errorf("read encapsulated message: %w", err)
	}
	return nil
}

// Write ...
func (pk *ReliablePacket) Write(w io.Writer) {
	_ = binary.Write(w, binary.LittleEndian, pk.RecipientID)
	_ = binary.Write(w, binary.LittleEndian, pk.Nonce)
	_ = binary.Write(w, binary.LittleEndian, pk.Sequence)
	_, _ = w.Write(marshalPayload(&pk.Message, pk.SenderID))
}
