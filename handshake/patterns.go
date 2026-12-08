package handshake

import (
	"fmt"

	"github.com/flynn/noise"
	"github.com/slackhq/nebula/header"
)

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

	// withKEM patterns are ML-KEM patterns, kemPattern in place of pattern,
	// running the hybrid KEM chosen by the certificate's curve. They carry
	// composite static keys and need certificates on a hybrid curve on both
	// sides; every other pattern refuses them.
	withKEM    bool
	kemPattern noise.MLKEMPattern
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

	// IX1 with a hybrid KEM (github.com/flynn/noise, Noise_IX1+mlkem):
	//   msg1 (I->R): e, s              payload + cert
	//   msg2 (R->I): ekem, skem, s     payload + cert
	//   msg3 (I->R): skem
	// There are no DH tokens: e, s and every KEM ciphertext are hybrid, the
	// ML-KEM-768 part followed by the X25519 part, and both shared secrets are
	// mixed in. The static key is the hybrid certificate's public key, so it
	// travels in s and the certificate leaves it out, as for any curve; the
	// certificate lays its halves out in another order. The responder
	// authenticates the initiator when msg3 decrypts, and the initiator the
	// responder when the first packet under the new keys does.
	header.HandshakeIX1MLKEM: {
		withKEM:    true,
		kemPattern: noise.MLKEMPatternIX1,
		msgs: []msgFlags{
			{expectsPayload: true, expectsCert: true},
			{expectsPayload: true, expectsCert: true},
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
