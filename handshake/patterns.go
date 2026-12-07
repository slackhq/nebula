package handshake

import (
	"fmt"
	"slices"

	"github.com/DefinedNet/noise"
	"github.com/slackhq/nebula/header"
)

// handshakeHybridIX extends noise.HandshakeHybridIX with an empty fourth message
// (R->I) so the responder proves possession of its static KEM key inside the
// handshake before the initiator derives transport keys.
var handshakeHybridIX = noise.HandshakePattern{
	Name: "IXhybrid4",
	Messages: append(
		slices.Clone(noise.HandshakeHybridIX.Messages),
		[]noise.MessagePattern{},
	),
}

// msgFlags tracks what application data a handshake message carries.
type msgFlags struct {
	expectsPayload bool // message carries indexes and time
	expectsCert    bool // message carries the certificate
}

// subtypeInfo bundles the noise pattern with the per-message flags for a
// given handshake subtype.
type subtypeInfo struct {
	pattern noise.HandshakePattern
	msgs    []msgFlags

	// withKEM patterns run a KEM beside the DH function, both chosen by the
	// certificate's curve. They carry composite static keys and need
	// certificates on a hybrid curve on both sides; every other pattern refuses them.
	withKEM bool
}

// subtypeInfos defines the noise pattern and message content layout for each handshake subtype.
var subtypeInfos = map[header.MessageSubType]subtypeInfo{
	// IX: 2 messages, both carry payload and cert
	header.HandshakeIXPSK0: {
		pattern: noise.HandshakeIX,
		msgs: []msgFlags{
			{expectsPayload: true, expectsCert: true},
			{expectsPayload: true, expectsCert: true},
		},
	},

	// Hybrid IX (4 messages, extending github.com/DefinedNet/noise HandshakeHybridIX):
	//   msg1 (I->R): e, s                          payload + cert
	//   msg2 (R->I): ekem, skem, e, ee, se, s, es  payload + cert
	//   msg3 (I->R): skem
	//   msg4 (R->I): (empty)
	// e and s are composite, DH || KEM, except the responder's e: it follows
	// the responder's ekem, which already completed the ephemeral KEM exchange,
	// so it carries only the DH key. The static key is the hybrid certificate's
	// public key, so it travels in s and the certificate leaves it out, as for
	// any curve; the certificate may lay its halves out in another order. The
	// responder authenticates the initiator when msg3 decrypts and replies with
	// msg4; the initiator authenticates the responder's static KEM key when
	// msg4 decrypts, so neither side derives transport keys until both static
	// halves are verified.
	header.HandshakeIXHybrid: {
		pattern: handshakeHybridIX,
		withKEM: true,
		msgs: []msgFlags{
			{expectsPayload: true, expectsCert: true},
			{expectsPayload: true, expectsCert: true},
			{},
			{},
		},
	},

	// XX: 3 messages
	//   msg1 (I->R): payload only
	//   msg2 (R->I): payload + cert
	//   msg3 (I->R): cert only
	//header.HandshakeXXPSK0: {
	//	pattern: noise.HandshakeXX,
	//	msgs: []msgFlags{
	//		{expectsPayload: true, expectsCert: false},
	//		{expectsPayload: true, expectsCert: true},
	//		{expectsPayload: false, expectsCert: true},
	//	},
	//},
}

func subtypeInfoFor(subtype header.MessageSubType) (subtypeInfo, error) {
	if info, ok := subtypeInfos[subtype]; ok {
		return info, nil
	}
	return subtypeInfo{}, fmt.Errorf("%w: %d", ErrUnknownSubtype, subtype)
}
