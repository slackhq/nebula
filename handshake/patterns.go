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
	// confirm appends an empty responder confirmation message after an odd-length
	// Noise pattern so the handshake ends on a responder message and the initiator
	// never derives transport keys until the responder proves possession of its keys.
	confirm bool

	// Noise wire overhead counts (excluding the application payload) used to
	// pre-size outgoing message buffers before WriteMessage.
	keys int // public keys (e, s)
	kems int // KEM ciphertexts (ekem, skem)
	tags int // 16-byte AEAD tags (encrypted tokens + encrypted payload)
}

// noisePattern abstracts classical Noise handshake patterns and ML-KEM patterns
// so subtypeInfo does not carry mutually exclusive fields.
type noisePattern interface {
	name() string
	validate(noiseMsgs int) error
	build(cred *Credential, initiator bool) (*noise.HandshakeState, error)
}

type classicalPattern struct {
	noise.HandshakePattern
}

func (p classicalPattern) name() string { return p.Name }

func (p classicalPattern) validate(noiseMsgs int) error {
	if len(p.Messages) != noiseMsgs {
		return fmt.Errorf("pattern %q has %d Noise messages, expected %d", p.Name, len(p.Messages), noiseMsgs)
	}
	return nil
}

func (p classicalPattern) build(cred *Credential, initiator bool) (*noise.HandshakeState, error) {
	if cred.kemSuite != nil {
		return nil, fmt.Errorf("%w: %s", ErrCurveMismatch, cred.Cert.Curve())
	}
	hs, err := noise.NewHandshakeState(noise.Config{
		CipherSuite:   cred.cipherSuite,
		Pattern:       p.HandshakePattern,
		Initiator:     initiator,
		StaticKeypair: noise.DHKey{Private: cred.privateKey, Public: cred.publicKey},
	})
	if err != nil {
		return nil, fmt.Errorf("build noise state: %w", err)
	}
	return hs, nil
}

type kemPattern noise.KEMPattern

func (p kemPattern) name() string { return string(p) }

func (p kemPattern) validate(int) error {
	if p == "" {
		return fmt.Errorf("KEM subtype missing pattern")
	}
	return nil
}

func (p kemPattern) build(cred *Credential, initiator bool) (*noise.HandshakeState, error) {
	if cred.kemSuite == nil {
		return nil, fmt.Errorf("%w: %s", ErrCurveMismatch, cred.Cert.Curve())
	}
	hs, err := noise.NewKEMHandshakeState(noise.KEMPattern(p), noise.Config{
		CipherSuite: cred.kemSuite,
		Initiator:   initiator,
	})
	if err != nil {
		return nil, fmt.Errorf("build noise state: %w", err)
	}
	return hs, nil
}

// subtypeInfo bundles the noise pattern with the per-message flags for a
// given handshake subtype.
type subtypeInfo struct {
	pattern noisePattern
	msgs    []msgFlags
}

// validate enforces that every handshake pattern ends on a responder message
// (HandshakeManager only retries initiator messages while awaiting a reply)
// and that msgFlags aligns with the Noise pattern.
func (info subtypeInfo) validate() error {
	if info.pattern == nil {
		return fmt.Errorf("subtype missing noise pattern")
	}
	n := len(info.msgs)
	if n == 0 || n%2 != 0 {
		return fmt.Errorf("pattern %q ends on an initiator message (%d messages); add a trailing confirm message", info.pattern.name(), n)
	}
	for i := range n - 1 {
		if info.msgs[i].confirm {
			return fmt.Errorf("pattern %q sets confirm on non-final message %d", info.pattern.name(), i+1)
		}
	}
	noiseMsgs := n
	if info.msgs[n-1].confirm {
		if info.msgs[n-1].expectsPayload || info.msgs[n-1].expectsCert {
			return fmt.Errorf("pattern %q confirm message must not expect payload or cert", info.pattern.name())
		}
		noiseMsgs--
	}
	return info.pattern.validate(noiseMsgs)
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
		pattern: classicalPattern{noise.HandshakeIX},
		msgs: []msgFlags{
			{expectsPayload: true, expectsCert: true, keys: 2},
			{expectsPayload: true, expectsCert: true, keys: 2, tags: 2},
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
		pattern: kemPattern(noise.KEMPatternIX1),
		msgs: []msgFlags{
			{expectsPayload: true, expectsCert: true, keys: 2},
			{expectsPayload: true, expectsCert: true, keys: 1, kems: 2, tags: 3},
			{kems: 1, tags: 2},
			{confirm: true},
		},
	},

	// XX: 3 Noise messages + confirm
	//   msg1 (I->R): payload only
	//   msg2 (R->I): payload + cert
	//   msg3 (I->R): cert only
	//   msg4 (R->I): (empty confirm)
	//header.HandshakeXXPSK0: {
	//	pattern: classicalPattern{noise.HandshakeXX},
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
	return info, nil
}
