// Package fec implements the systematic Reed-Solomon erasure code used to carry
// handshake messages that do not fit in a single UDP packet.
//
// A message is split into K equally sized data symbols (the last one zero
// padded). Symbol indexes 0..K-1 are the data symbols themselves; indexes
// K..MaxSymbols-1 are repair symbols. Any K distinct symbols reconstruct the
// message. Repair symbols are generated on demand, so a sender can emit fresh
// ones on every retransmit and a receiver can merge everything it has seen.
package fec

import (
	"bytes"
	"errors"
	"fmt"
	"slices"
)

// MaxSymbols is the number of distinct symbols, data and repair together, one
// message can be encoded into. It is bounded by the size of GF(2^8).
const MaxSymbols = 256

var (
	ErrInvalidLayout = errors.New("invalid fec layout")
	ErrIndexRange    = errors.New("symbol index out of range")
	ErrSymbolSize    = errors.New("symbol has the wrong size")
	ErrNotEnough     = errors.New("not enough symbols to decode")
	ErrCorrupt       = errors.New("decoded message has non-zero padding")
)

// Layout describes how a message is split into symbols. Both ends derive it
// from the message length alone, so it never has to be sent.
type Layout struct {
	MsgLen     int // length of the message in bytes
	K          int // number of data symbols
	SymbolSize int // size of every symbol, data and repair
}

// NewLayout returns the layout for a message of msgLen bytes carried in symbols
// of at most maxSymbolSize bytes. Symbols are balanced, so padding is always
// less than K bytes.
func NewLayout(msgLen, maxSymbolSize int) (Layout, error) {
	if msgLen <= 0 || maxSymbolSize <= 0 {
		return Layout{}, ErrInvalidLayout
	}
	k := (msgLen + maxSymbolSize - 1) / maxSymbolSize
	if k >= MaxSymbols {
		return Layout{}, fmt.Errorf("%w: %d data symbols", ErrInvalidLayout, k)
	}
	return Layout{
		MsgLen:     msgLen,
		K:          k,
		SymbolSize: (msgLen + k - 1) / k,
	}, nil
}

// Encoder produces symbols for one message.
type Encoder struct {
	layout Layout
	data   [][]byte
}

// NewEncoder splits msg into data symbols. They alias msg, all but a padded
// last symbol, so msg must not change while the Encoder is in use.
func NewEncoder(msg []byte, maxSymbolSize int) (*Encoder, error) {
	l, err := NewLayout(len(msg), maxSymbolSize)
	if err != nil {
		return nil, err
	}

	data := make([][]byte, l.K)
	for i := range data {
		data[i] = msg[i*l.SymbolSize : min((i+1)*l.SymbolSize, len(msg))]
	}
	if last := data[l.K-1]; len(last) < l.SymbolSize {
		data[l.K-1] = append(make([]byte, 0, l.SymbolSize), last...)[:l.SymbolSize]
	}
	return &Encoder{layout: l, data: data}, nil
}

func (e *Encoder) Layout() Layout {
	return e.layout
}

// Symbol appends the symbol with the given index to dst and returns the result.
func (e *Encoder) Symbol(dst []byte, index int) ([]byte, error) {
	if index < 0 || index >= MaxSymbols {
		return nil, ErrIndexRange
	}
	if index < e.layout.K {
		return append(dst, e.data[index]...), nil
	}

	start := len(dst)
	dst = slices.Grow(dst, e.layout.SymbolSize)[:start+e.layout.SymbolSize]
	out := dst[start:]
	clear(out)
	for col, d := range e.data {
		mulAdd(out, d, coefficient(index, col))
	}
	return dst, nil
}

// Matches reports whether sym is the symbol with the given index of msg,
// encoded with maxSymbolSize. A repair symbol is computed into scratch, which
// must hold one symbol, so nothing is allocated.
func Matches(msg []byte, maxSymbolSize, index int, sym, scratch []byte) bool {
	l, err := NewLayout(len(msg), maxSymbolSize)
	if err != nil || index < 0 || index >= MaxSymbols || len(sym) != l.SymbolSize || len(scratch) < l.SymbolSize {
		return false
	}
	data := func(col int) []byte {
		return msg[col*l.SymbolSize : min((col+1)*l.SymbolSize, len(msg))]
	}

	if index < l.K {
		d := data(index)
		if !bytes.Equal(sym[:len(d)], d) {
			return false
		}
		for _, b := range sym[len(d):] {
			if b != 0 {
				return false
			}
		}
		return true
	}

	out := scratch[:l.SymbolSize]
	clear(out)
	for col := range l.K {
		// The padding of a short last symbol is zero and adds nothing.
		d := data(col)
		mulAdd(out[:len(d)], d, coefficient(index, col))
	}
	return bytes.Equal(out, sym)
}

// Decoder collects symbols for one message until it can reconstruct it.
// It stores at most K symbols, so its memory is bounded by the layout no matter
// how many symbols arrive.
//
// TODO(in-place decode): for receivers that already hold state for the message,
// the initiator's msg2 slots and a pending responder's msg3, store into one
// buffer of K*SymbolSize (plus room for the Nebula header) allocated from the
// layout: data symbol i at offset i*SymbolSize, repair symbols parked in the
// slots of data symbols not seen yet (moved to another empty slot if that data
// symbol arrives; one always exists while fewer than K are held). Decode then
// folds the known columns into each parked repair symbol in place and runs
// Gauss-Jordan across those rows in place; a Cauchy submatrix needs no
// pivoting, so each solution lands in the slot of its own column and the
// buffer is the packet. That removes the per-symbol copies, about 10KB and a
// dozen allocations per msg2, at the
// cost of holding K*SymbolSize from the first fragment and destroying the
// input on a failed decode. It is not for the responder's msg1 table, which
// must never allocate from a claimed size.
type Decoder struct {
	layout Layout
	syms   map[int][]byte
}

// NewDecoder returns a decoder for a message of msgLen bytes that was encoded
// with the same maxSymbolSize.
func NewDecoder(msgLen, maxSymbolSize int) (*Decoder, error) {
	l, err := NewLayout(msgLen, maxSymbolSize)
	if err != nil {
		return nil, err
	}
	return &Decoder{layout: l, syms: make(map[int][]byte)}, nil
}

func (d *Decoder) Layout() Layout {
	return d.layout
}

// Stored returns the number of symbols held.
func (d *Decoder) Stored() int {
	return len(d.syms)
}

// Has reports whether the symbol with the given index is held.
func (d *Decoder) Has(index int) bool {
	_, ok := d.syms[index]
	return ok
}

// Ready reports whether enough symbols have arrived to decode.
func (d *Decoder) Ready() bool {
	return len(d.syms) >= d.layout.K
}

// Add stores a copy of the symbol. Duplicates, and anything beyond the first K
// distinct symbols, are ignored. It returns whether the decoder is ready.
func (d *Decoder) Add(index int, sym []byte) (bool, error) {
	if index < 0 || index >= MaxSymbols {
		return d.Ready(), ErrIndexRange
	}
	if len(sym) != d.layout.SymbolSize {
		return d.Ready(), ErrSymbolSize
	}
	if _, ok := d.syms[index]; ok || d.Ready() {
		return d.Ready(), nil
	}
	d.syms[index] = append([]byte(nil), sym...)
	return d.Ready(), nil
}

// Decode reconstructs the message from the stored symbols and appends it to
// dst. Decoding needs the padding of the last symbol too, so dst has to have
// room for K*SymbolSize bytes or it is grown to.
func (d *Decoder) Decode(dst []byte) ([]byte, error) {
	if !d.Ready() {
		return nil, ErrNotEnough
	}
	l := d.layout

	// Reserve room for all data symbols (including trailing padding on the last).
	start := len(dst)
	dst = slices.Grow(dst, l.K*l.SymbolSize)[:start+l.K*l.SymbolSize]
	out := dst[start:]

	// Copy known data symbols into their slots and record missing indices on the stack.
	// Missing slots are overwritten with repair symbols below, so they need not be cleared.
	var missingBuf [MaxSymbols]byte
	missing := missingBuf[:0]
	for i := range l.K {
		if s, ok := d.syms[i]; ok {
			copy(out[i*l.SymbolSize:], s)
		} else {
			missing = append(missing, byte(i))
		}
	}

	if n := len(missing); n > 0 {
		// Pick n repair symbols deterministically to form a square n x n system.
		var repairBuf [MaxSymbols]byte
		repair := repairBuf[:0]
		for idx := range d.syms {
			if idx >= l.K {
				repair = append(repair, byte(idx))
			}
		}
		if len(repair) < n {
			return nil, ErrNotEnough
		}
		slices.Sort(repair)
		repair = repair[:n]

		// Flat n x n decode matrix, stack-backed for common loss counts.
		var mBuf [16 * 16]byte
		var m []byte
		if n*n <= len(mBuf) {
			m = mBuf[:n*n]
		} else {
			m = make([]byte, n*n)
		}

		// Each repair symbol r satisfies r = sum_col coefficient(r, col) * data[col].
		// Park each repair symbol in a missing slot of out and fold the known data
		// columns into it, leaving a square Cauchy system in the missing columns.
		for ri, row := range repair {
			slot := out[int(missing[ri])*l.SymbolSize : (int(missing[ri])+1)*l.SymbolSize]
			copy(slot, d.syms[int(row)])
			mi := 0
			for col := range l.K {
				if mi < n && int(missing[mi]) == col {
					m[ri*n+mi] = coefficient(int(row), col)
					mi++
					continue
				}
				mulAdd(slot, out[col*l.SymbolSize:(col+1)*l.SymbolSize], coefficient(int(row), col))
			}
		}

		// Solve m*x = rhs in place via pivot-free Gauss-Jordan; every leading principal
		// minor of a Cauchy matrix is non-zero, so each solution lands in its own slot.
		if !solve(m, n, out, missing, l.SymbolSize) {
			// Unreachable for a Cauchy matrix
			return nil, errors.New("fec: singular decode matrix")
		}
	}

	// Reject non-zero trailing padding (corruption), then trim to MsgLen.
	for _, b := range out[l.MsgLen:] {
		if b != 0 {
			return nil, ErrCorrupt
		}
	}
	return dst[:start+l.MsgLen], nil
}
