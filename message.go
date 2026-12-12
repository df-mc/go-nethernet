package nethernet

import (
	"fmt"
	"io"
	"sync"

	"github.com/pion/webrtc/v4"
)

// MessageReliability represents the reliability of messages sent in a data channel.
// It is an internal type specific to this package's implementation, and shouldn't
// be sent over network in any way.
type MessageReliability uint8

const (
	// MessageReliabilityReliable guarantees the ordering of messages. Currently, this is the
	// only reliability parameter used in the game.
	MessageReliabilityReliable MessageReliability = iota
	// MessageReliabilityUnreliable seems to be unused, and it is unclear how it
	// works with multiple segments as packet drops could leave the message data
	// in unconstructed state.
	// While it is technically possible to send or receive packets in this channel,
	// it is currently recommended to use only MessageReliabilityReliable.
	MessageReliabilityUnreliable

	// messageReliabilityCapacity is the maximum value for MessageReliability, used as the capacity for array.
	messageReliabilityCapacity
)

// Parameters returns a [webrtc.DataChannelParameters], which may be used for creating a data channel for
// the MessageReliability or to ensure that a data channel is valid to handle it in the Conn.
func (r MessageReliability) Parameters() *webrtc.DataChannelParameters {
	switch r {
	case MessageReliabilityReliable:
		return &webrtc.DataChannelParameters{
			Label:   "ReliableDataChannel",
			Ordered: true,
		}
	case MessageReliabilityUnreliable:
		param := uint16(0)
		return &webrtc.DataChannelParameters{
			Label:          "UnreliableDataChannel",
			MaxRetransmits: &param,
		}
	default:
		panic(fmt.Sprintf("nethernet: MessageReliability.Parameters: unknown value: %d", r))
	}
}

// Valid determines whether the [webrtc.DataChannel] can be safe to use in Conn.
// If the data channel does not have the exact same parameters returned by [MessageReliability.Parameters],
// it will return false.
func (r MessageReliability) Valid(channel *webrtc.DataChannel) bool {
	params := r.Parameters()
	// Compare non-pointer values
	if channel.Label() != params.Label ||
		channel.Protocol() != params.Protocol ||
		channel.Ordered() != params.Ordered ||
		channel.Negotiated() != params.Negotiated {
		return false
	}
	// Compare pointer values that should be compared deeply with the underlying values
	return r.compareOptional(channel.MaxPacketLifeTime(), params.MaxPacketLifeTime) &&
		r.compareOptional(channel.MaxRetransmits(), params.MaxRetransmits)
}

// compareOptional returns true if both optional uint16 values are equal.
// It evaluates two nil *uint16s as equal, and if both pointers are non nil,
// it compares the underlying uint16 values. If one is nil and the other is not,
// it returns false.
func (r MessageReliability) compareOptional(a, b *uint16) bool {
	if a != nil && b != nil {
		return *a == *b
	}
	return a == nil && b == nil
}

// wrapDataChannel wraps a [webrtc.DataChannel] and sets up handlers to reconstruct
// fragmented messages. Received message segments are reassembled and sent to packets
// when all segments have arrived. onOpen, if non-nil, runs once the channel opens.
func wrapDataChannel(channel *webrtc.DataChannel, reliability MessageReliability, conn *Conn, onOpen func()) *dataChannel {
	ch := &dataChannel{
		DataChannel: channel,
		out: newSendQueue(conn.ctx, channel, maxSendBufferedAmount, func(err error) {
			cause := fmt.Errorf("nethernet: send on data channel %q: %w", channel.Label(), err)
			// Cancel now so the failed write reports cause. Closing stops the
			// transports, so keep it off the sending goroutine.
			conn.cancel(cause)
			go conn.close(cause)
		}),
		reliability: reliability,
		// Previously, message.data was pre-allocated for all possible segments.
		// Since most messages are smaller than 256KB and don't require fragmentation,
		// we no longer need to pre-allocate a large buffer.
		message:  &message{},
		packets:  make(chan []byte),
		close:    make(chan struct{}),
		readDone: make(chan struct{}),
	}
	ch.OnOpen(func() {
		ch.out.retry()
		if onOpen != nil {
			onOpen()
		}
	})
	ch.OnMessage(func(msg webrtc.DataChannelMessage) {
		if err := ch.handleMessage(msg.Data); err != nil {
			// Receiving an invalid or incomplete message is considered unrecoverable
			// as segmented packets cannot be completed. Closing the connection also
			// helps mitigate malformed or malicious input from a peer.
			// The DataChannel invokes this callback while holding an internal lock,
			// so the connection is closed in a goroutine to avoid deadlock.
			go conn.close(fmt.Errorf("nethernet: handle message in %s: %w", ch.Label(), err))
		}
	})
	ch.OnClose(func() {
		ch.endRead()
		// This handler function itself is invoked while holding an internal lock, so call close in a goroutine to avoid deadlock.
		go conn.close(fmt.Errorf("nethernet: data channel %q closed by remote peer", ch.Label()))
	})
	return ch
}

// dataChannel represents the data channel responsible for sending and receiving messages in MessageReliability
// within a Conn. It contains the fields necessary for handling multiple segments received in the embedded [webrtc.DataChannel].
type dataChannel struct {
	*webrtc.DataChannel

	// out delivers outbound messages once the channel is open and has room.
	out *sendQueue

	// An embedded message contains the buffer that holds the segments received
	// to now and the count of the last segment count.
	*message
	// messageMu guards message because Pion may invoke OnMessage concurrently
	// with Conn/data channel closure.
	messageMu sync.Mutex

	// reliability is the reliability parameter for dataChannel.
	// It controls how multiple segments received in the data channel is handled.
	reliability MessageReliability

	// When writing multiple segments to the dataChannel, it should be locked using
	// its embedded [sync.Mutex] for guaranteeing ordered segment counts.
	write sync.Mutex

	// packets can be used to receive packets that are fully-reconstructed from
	// one or more segments received in the dataChannel.
	packets chan []byte
	// pending holds packets completed once the dataChannel closed, which Receive returns
	// before reporting the closure. It is guarded by pendingMu.
	pending   [][]byte
	pendingMu sync.Mutex

	// close is closed once the Conn closes. Completed packets then go to pending.
	close chan struct{}
	once  sync.Once
	// readDone is closed once Pion stops delivering messages, so pending is final.
	readDone chan struct{}
	readOnce sync.Once
}

// message represents the structure of remote messages sent in ReliableDataChannel.
type message struct {
	// segments represents the number of segments the message is split into.
	segments uint8
	// data represents the payload of the message.
	data []byte
}

// parseMessage parses the provided data into a message. The first byte indicates the count of segments,
// and the remaining bytes are its payload. If the data is less than 2 bytes, an error is returned.
func parseMessage(b []byte) (*message, error) {
	if len(b) < 2 {
		return nil, io.ErrUnexpectedEOF
	}
	return &message{
		segments: b[0],
		data:     b[1:],
	}, nil
}

// handleMessage handles a message received from a [webrtc.DataChannel] for the reliability. It parses
// the incoming data into a message using parseMessage and handles the segments, and if all segments has
// been received, it sends the buffer to either [Conn.Read] or [Conn.ReadPacket].
func (c *dataChannel) handleMessage(b []byte) error {
	msg, err := parseMessage(b)
	if err != nil {
		return fmt.Errorf("parse: %w", err)
	}

	if c.reliability == MessageReliabilityUnreliable && msg.segments > 0 {
		return fmt.Errorf("unexpected segment count on UnreliableDataChannel: %d", msg.segments)
	}

	c.messageMu.Lock()
	defer c.messageMu.Unlock()

	if c.segments > 0 && c.segments-1 != msg.segments {
		return fmt.Errorf("invalid promised segments: expected %d, got %d", c.segments-1, msg.segments)
	}

	c.segments = msg.segments
	c.data = append(c.data, msg.data...)

	if c.segments > 0 {
		return nil
	}

	select {
	case <-c.close:
	default:
		select {
		case c.packets <- c.data:
			c.data = nil
			return nil
		case <-c.close:
		}
	}
	// Once stopped, every completed packet goes to pending, so none overtakes one queued there.
	c.pendingMu.Lock()
	c.pending = append(c.pending, c.data)
	c.pendingMu.Unlock()
	c.data = nil
	return nil
}

// takePending returns the oldest packet completed once the dataChannel closed.
func (c *dataChannel) takePending() ([]byte, bool) {
	c.pendingMu.Lock()
	defer c.pendingMu.Unlock()
	if len(c.pending) == 0 {
		return nil, false
	}
	pk := c.pending[0]
	c.pending[0] = nil // A closed Conn can outlive its packets, so the queue must not keep them.
	c.pending = c.pending[1:]
	if len(c.pending) == 0 {
		c.pending = nil
	}
	return pk, true
}

// stop makes handleMessage put completed packets in pending instead of waiting for Receive.
// Once it returns, a packet that was waiting for Receive is in pending.
func (c *dataChannel) stop() {
	c.once.Do(func() {
		close(c.close)
		c.out.close(net.ErrClosed)
		c.messageMu.Lock()
		defer c.messageMu.Unlock()
	})
}

// endRead marks that Pion delivers no more messages to the dataChannel.
func (c *dataChannel) endRead() {
	c.readOnce.Do(func() { close(c.readDone) })
}
