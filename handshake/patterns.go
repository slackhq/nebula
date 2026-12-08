package handshake

import (
	"fmt"
	"slices"

	"github.com/flynn/noise"
	"github.com/slackhq/nebula/header"
)

// msgFlags tracks what application data a handshake message carries.
type msgFlags struct {
	expectsPayload bool // message carries indexes and time
	expectsCert    bool // message carries the certificate
	// confirm appends an empty responder confirmation message after an odd-length
	// Noise pattern so the handshake ends on a responder message and the initiator
	// never derives transport keys until the responder proves possession of its keys.
	confirm bool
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

// noisePattern returns the Noise HandshakePattern to drive, appending an empty
// responder confirmation message when the final msgFlags entry sets confirm.
func (info subtypeInfo) noisePattern() noise.HandshakePattern {
	p := info.pattern
	if len(info.msgs) > 0 && info.msgs[len(info.msgs)-1].confirm {
		p.Name += "+confirm"
		p.Messages = append(slices.Clone(p.Messages), []noise.MessagePattern{})
	}
	return p
}

// validate enforces that every handshake pattern ends on a responder message
// (HandshakeManager only retries initiator messages while awaiting a reply)
// and that msgFlags aligns with the Noise pattern.
func (info subtypeInfo) validate() error {
	n := len(info.msgs)
	if n == 0 || n%2 != 0 {
		return fmt.Errorf("pattern %q ends on an initiator message (%d messages); add a trailing confirm message", info.pattern.Name, n)
	}
	for i := range n - 1 {
		if info.msgs[i].confirm {
			return fmt.Errorf("pattern %q sets confirm on non-final message %d", info.pattern.Name, i+1)
		}
	}
	last := info.msgs[n-1]
	if info.withKEM {
		if info.kemPattern == "" {
			return fmt.Errorf("withKEM subtype missing kemPattern")
		}
		if last.confirm && (last.expectsPayload || last.expectsCert) {
			return fmt.Errorf("pattern %q confirm message must not expect payload or cert", info.kemPattern)
		}
		return nil
	}
	if last.confirm {
		if len(info.pattern.Messages) != n-1 {
			return fmt.Errorf("pattern %q with confirm must have %d Noise messages, got %d", info.pattern.Name, n-1, len(info.pattern.Messages))
		}
		if last.expectsPayload || last.expectsCert {
			return fmt.Errorf("pattern %q confirm message must not expect payload or cert", info.pattern.Name)
		}
		return nil
	}
	if len(info.pattern.Messages) != n {
		return fmt.Errorf("pattern %q has %d Noise messages but %d msgFlags entries", info.pattern.Name, len(info.pattern.Messages), n)
	}
	return nil
}

func init() {
	for st, info := range subtypeInfos {
		if err := info.validate(); err != nil {
			panic(fmt.Sprintf("invalid handshake subtype %d: %v", st, err))
		}
	}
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

	// IX1 with a hybrid KEM (github.com/flynn/noise, Noise_IX1+mlkem) + confirm:
	//   msg1 (I->R): e, s              payload + cert
	//   msg2 (R->I): ekem, skem, s     payload + cert
	//   msg3 (I->R): skem
	//   msg4 (R->I): (empty confirm)
	// There are no DH tokens: e, s and every KEM ciphertext are hybrid, the
	// ML-KEM-768 part followed by the X25519 part, and both shared secrets are
	// mixed in. The static key is the hybrid certificate's public key, so it
	// travels in s and the certificate leaves it out, as for any curve. The
	// responder authenticates the initiator when msg3 decrypts and replies with
	// msg4; the initiator authenticates the responder's static key when msg4
	// decrypts, so neither side exposes transport keys until both sides are verified.
	header.HandshakeIX1MLKEM: {
		withKEM:    true,
		kemPattern: noise.MLKEMPatternIX1,
		msgs: []msgFlags{
			{expectsPayload: true, expectsCert: true},
			{expectsPayload: true, expectsCert: true},
			{},
			{confirm: true},
		},
	},

	// XX: 3 Noise messages + confirm
	//   msg1 (I->R): payload only
	//   msg2 (R->I): payload + cert
	//   msg3 (I->R): cert only
	//   msg4 (R->I): (empty confirm)
	//header.HandshakeXXPSK0: {
	//	pattern: noise.HandshakeXX,
	//	msgs: []msgFlags{
	//		{expectsPayload: true, expectsCert: false},
	//		{expectsPayload: true, expectsCert: true},
	//		{expectsPayload: false, expectsCert: true},
	//		{confirm: true},
	//	},
	//},
}

func subtypeInfoFor(subtype header.MessageSubType) (subtypeInfo, error) {
	info, ok := subtypeInfos[subtype]
	if !ok {
		return subtypeInfo{}, fmt.Errorf("%w: %d", ErrUnknownSubtype, subtype)
	}
	if err := info.validate(); err != nil {
		return subtypeInfo{}, err
	}
	return info, nil
}
