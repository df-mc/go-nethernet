package discovery

import (
	"encoding/binary"
	"io"
)

// AcknowledgementPacket is sent in response to every ReliablePacket, including repeated ones.
type AcknowledgementPacket struct {
	// RecipientID is the network ID that sent the ReliablePacket.
	RecipientID uint64
	// Nonce is the Nonce of the ReliablePacket.
	Nonce uint64
	// Sequence is the Sequence of the ReliablePacket.
	Sequence uint64
}

// ID ...
func (*AcknowledgementPacket) ID() uint16 { return IDAcknowledgementPacket }

// Read ...
func (pk *AcknowledgementPacket) Read(r io.Reader) error {
	return binary.Read(r, binary.LittleEndian, pk)
}

// Write ...
func (pk *AcknowledgementPacket) Write(w io.Writer) {
	_ = binary.Write(w, binary.LittleEndian, pk)
}
