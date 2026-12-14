package fragment

import (
	"errors"

	"github.com/slackhq/nebula/handshake/fec"
	"github.com/slackhq/nebula/header"
)

// ErrMismatch is returned when a fragment disagrees with the message it claims to
// belong to. The caller should discard the whole assembly.
var ErrMismatch = errors.New("fragment does not match its message")

// Assembly collects the fragments of one incoming message. Its memory is bounded
// by the message length: at most K symbols are kept however many arrive.
//
// An Assembly is not safe for concurrent use.
type Assembly struct {
	fragID   uint32
	msgLen   uint16
	dec      *fec.Decoder
	received int
}

// NewAssembly starts an assembly for the message a fragment parsed by Parse
// belongs to. The fragment itself still has to be passed to Add.
func NewAssembly(h Header, sym []byte) (*Assembly, error) {
	l, err := h.AcceptLayout(len(sym))
	if err != nil {
		return nil, err
	}
	dec, err := fec.NewDecoder(l.MsgLen, l.SymbolSize)
	if err != nil {
		return nil, err
	}
	return &Assembly{fragID: h.FragID, msgLen: h.MsgLen, dec: dec}, nil
}

// Belongs reports whether a fragment parsed by Parse can be part of the message
// being assembled: its FragID and MsgLen are the message's and its symbol is the
// size of the first one. A sender never changes any of them for one message.
func (a *Assembly) Belongs(h Header, sym []byte) bool {
	return h.FragID == a.fragID && h.MsgLen == a.msgLen && len(sym) == a.dec.Layout().SymbolSize
}

// Add records a fragment parsed by Parse. It returns true once enough symbols
// are held to call Decode.
func (a *Assembly) Add(h Header, sym []byte) (bool, error) {
	if !a.Belongs(h, sym) {
		return a.dec.Ready(), ErrMismatch
	}
	a.received += header.Len + HeaderLen + len(sym)
	return a.dec.Add(int(h.Index), sym)
}

// wouldStore returns how many bytes Add would retain for this fragment.
func (a *Assembly) wouldStore(h Header, sym []byte) int {
	if !a.Belongs(h, sym) || a.dec.Ready() || a.dec.Has(int(h.Index)) {
		return 0
	}
	return len(sym)
}

// Decode reconstructs the message and appends it to dst, see fec.Decoder.Decode.
// It requires Add to have reported ready.
func (a *Assembly) Decode(dst []byte) ([]byte, error) {
	return a.dec.Decode(dst)
}

// Stored returns the number of symbol bytes held.
func (a *Assembly) Stored() int {
	return a.dec.Stored() * a.dec.Layout().SymbolSize
}

// Received returns the number of packet bytes received for this message,
// duplicates included. It is the basis for the amplification budget.
func (a *Assembly) Received() int {
	return a.received
}

// Matches reports whether a fragment parsed by Parse carries a symbol of msg, the
// message alone without its Nebula header, encoded in symbols of its size. It
// lets a receiver that keeps a message it already handled recognise copies of it
// without reassembling them.
func Matches(msg []byte, h Header, sym []byte) bool {
	if int(h.MsgLen) != len(msg) {
		return false
	}
	// A symbol larger than this sender's is matched a piece at a time.
	var scratch [MaxSymbolSize]byte
	return fec.Matches(msg, int(h.Index), sym, scratch[:])
}
