// Package fragment carries handshake messages that do not fit in one UDP
// packet. A message is Reed-Solomon coded into equally sized symbols (see
// handshake/fec) and each symbol travels in its own packet:
//
//	Nebula header (16) | Fragment header (8) | [cookie (16)] | symbol
//
// The fragment header is FragID u32 | MsgLen u16 | Index u8 | Flags u8, all big
// endian. A receiver derives the symbol layout from MsgLen and the size of the
// symbol, so the symbol size is the sender's choice and is never sent; every
// fragment of a message carries a symbol of the same size. FlagCookie marks a
// cookie a responder under load asked for; room for it is always reserved, so a
// fragment never outgrows MaxPacketLen.
package fragment

import (
	"encoding/binary"
	"errors"

	"github.com/slackhq/nebula/handshake/fec"
	"github.com/slackhq/nebula/header"
)

const (
	// HeaderLen is the size of the fragment header that follows the Nebula header.
	HeaderLen = 8

	// CookieLen is the size of the cookie a fragment carries when FlagCookie is set.
	CookieLen = 16

	// FlagCookie marks a fragment that carries a cookie after its header.
	FlagCookie uint8 = 0x01

	// MaxPacketLen bounds every fragment packet, Nebula header included. A relayed
	// fragment gains a 16 byte header and a 16 byte tag, which lands exactly on
	// the 1232 byte UDP payload available on an IPv6 minimum MTU path.
	MaxPacketLen = 1200

	// MaxSymbolSize is the largest symbol that fits in MaxPacketLen alongside a
	// cookie. It is what this sender uses; a receiver takes any symbol size.
	MaxSymbolSize = MaxPacketLen - header.Len - HeaderLen - CookieLen

	// MaxDataSymbols bounds the data symbols of one message a receiver accepts,
	// whatever symbol size the sender chose. It caps the work of decoding a
	// message from a sender that has not authenticated, which tiny symbols would
	// otherwise raise to the 255 data symbols the code allows. The largest MsgLen
	// takes 57 at MaxSymbolSize.
	MaxDataSymbols = 64

	// MinSymbolSize is the smallest symbol a receiver accepts, unless the whole
	// message is shorter. Most of the cost of a fragment from a sender that has
	// not authenticated is per packet, and smaller symbols would let it send up
	// to MaxDataSymbols packets for a message a few would carry. A sender at
	// MaxSymbolSize never uses symbols under 581 bytes.
	MinSymbolSize = 512
)

var (
	ErrShortFragment = errors.New("fragment is too short")
	ErrFragID        = errors.New("fragment has a zero FragID")
	ErrMsgLen        = errors.New("fragment has a zero MsgLen")
	ErrNoCookie      = errors.New("fragment is too short for its cookie")
	ErrSymbolSize    = errors.New("fragment has an invalid symbol size")
	ErrSubtype       = errors.New("handshake subtype has no fragmented form")
)

// Cookie proves a sender received a responder's reply at its address.
type Cookie [CookieLen]byte

// Header is the fragment header.
type Header struct {
	FragID uint32 // the sender's local index for this handshake, never zero
	MsgLen uint16 // length of the whole message
	Index  uint8  // symbol index, data below K and repair from K
	Flags  uint8  // FlagCookie; other bits are sent as zero and ignored when received
	Cookie Cookie // valid when Flags has FlagCookie
}

func (h Header) HasCookie() bool {
	return h.Flags&FlagCookie != 0
}

// Encode appends the header, and its cookie if it has one, to b.
func (h Header) Encode(b []byte) []byte {
	b = binary.BigEndian.AppendUint32(b, h.FragID)
	b = binary.BigEndian.AppendUint16(b, h.MsgLen)
	b = append(b, h.Index, h.Flags)
	if h.HasCookie() {
		b = append(b, h.Cookie[:]...)
	}
	return b
}

// AcceptLayout returns the symbol layout of a message with the header's MsgLen
// carried in symbols of symbolSize bytes, or ErrSymbolSize if a receiver does
// not accept it. A receiver accepts only a balanced layout of at most
// MaxDataSymbols, as fec.LayoutFromMaxSymbol makes for any largest symbol: the
// symbols are as even as K allows, so the padding is less than K bytes. That
// leaves a sender one choice, K, and rules out a symbol bigger than the message
// or one padded out past what its K needs. Symbols must also be at least
// MinSymbolSize, or the whole message when it is shorter.
func (h Header) AcceptLayout(symbolSize int) (fec.Layout, error) {
	// A sender whose largest symbol is symbolSize uses exactly that size only when it is balanced.
	l, err := fec.LayoutFromMaxSymbol(int(h.MsgLen), symbolSize)
	if err != nil || l.SymbolSize != symbolSize || l.K > MaxDataSymbols || l.SymbolSize < min(l.MsgLen, MinSymbolSize) {
		return fec.Layout{}, ErrSymbolSize
	}
	return l, nil
}

// Parse validates the bytes following the Nebula header and splits them into
// the fragment header and the symbol. The symbol aliases b.
func Parse(b []byte) (Header, []byte, error) {
	if len(b) < HeaderLen {
		return Header{}, nil, ErrShortFragment
	}
	h := Header{
		FragID: binary.BigEndian.Uint32(b[0:4]),
		MsgLen: binary.BigEndian.Uint16(b[4:6]),
		Index:  b[6],
		Flags:  b[7],
	}
	if h.FragID == 0 {
		return Header{}, nil, ErrFragID
	}
	if h.MsgLen == 0 {
		return Header{}, nil, ErrMsgLen
	}
	b = b[HeaderLen:]
	if h.HasCookie() {
		if len(b) < CookieLen {
			return Header{}, nil, ErrNoCookie
		}
		copy(h.Cookie[:], b)
		b = b[CookieLen:]
	}

	if _, err := h.AcceptLayout(len(b)); err != nil {
		return Header{}, nil, ErrSymbolSize
	}
	return h, b, nil
}
