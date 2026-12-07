package handshake

import (
	"crypto/rand"
	"fmt"

	"github.com/DefinedNet/noise"
	"github.com/slackhq/nebula/cert"
)

// Credential holds everything needed to participate in a handshake
// at a given cert version. Version and Curve are read from Cert; the public
// half of the static keypair likewise comes from Cert.PublicKey().
type Credential struct {
	Cert        cert.Certificate     // the certificate
	Bytes       []byte               // pre-marshaled certificate bytes
	privateKey  []byte               // static private key, the DH half on a hybrid curve
	publicKey   []byte               // static public key, the DH half on a hybrid curve
	kemKey      noise.KEMKey         // static KEM keypair, only on a hybrid curve
	newKEM      func() noise.KEMFunc // the KEM for one handshake, holding kemKey expanded; only on a hybrid curve
	cipherSuite noise.CipherSuite    // pre-built cipher suite (DH + cipher + hash)
}

// NewCredential creates a Credential with all material needed for handshake
// participation. The cipherSuite should be pre-built by the caller with the
// appropriate DH function, cipher, and hash.
//
// On a hybrid curve privateKey is the host key, holding both the DH private
// key and the KEM seed, matching Cert.PublicKey(); one that does not fit the
// curve is an error, as is a hybrid curve with no KEM.
func NewCredential(
	c cert.Certificate,
	hsBytes []byte,
	privateKey []byte,
	cipherSuite noise.CipherSuite,
) (*Credential, error) {
	hc := &Credential{
		Cert:        c,
		Bytes:       hsBytes,
		privateKey:  privateKey,
		publicKey:   c.PublicKey(),
		cipherSuite: cipherSuite,
	}
	if curve := c.Curve(); curve.Hybrid() {
		var err error
		if hc.publicKey, hc.kemKey.Public, err = cert.SplitHybridPublicKey(curve, c.PublicKey()); err != nil {
			return nil, err
		}
		if hc.privateKey, hc.kemKey.Private, err = cert.SplitHybridPrivateKey(curve, privateKey); err != nil {
			return nil, err
		}
		s := curveSuites[curve]
		if s.newKEM == nil {
			return nil, fmt.Errorf("no KEM for curve %s", curve)
		}
		// Expand the static KEM key once rather than in every handshake.
		if hc.newKEM, err = s.newKEM(hc.kemKey.Private); err != nil {
			return nil, err
		}
	}
	return hc, nil
}

// buildHandshakeState creates a noise.HandshakeState from this credential. A
// hybrid pattern also gets its KEM and the static KEM key.
func (hc *Credential) buildHandshakeState(initiator bool, info subtypeInfo) (*noise.HandshakeState, error) {
	cfg := noise.Config{
		CipherSuite:   hc.cipherSuite,
		Random:        rand.Reader,
		Pattern:       info.noisePattern(),
		Initiator:     initiator,
		StaticKeypair: noise.DHKey{Private: hc.privateKey, Public: hc.publicKey},
	}
	if info.withKEM {
		cfg.KEMFunc = hc.newKEM()
		cfg.StaticKEMKeypair = hc.kemKey
	}
	return noise.NewHandshakeState(cfg)
}

// GetCredentialFunc returns the handshake credential for the given version,
// or nil if that version is not available.
//
// Implementations must return credentials drawn from a snapshot stable for
// the lifetime of any single Machine. The Machine may call this multiple
// times during a handshake (e.g. when negotiating to the peer's version)
// and assumes the underlying static keypair is consistent across calls.
type GetCredentialFunc func(v cert.Version) *Credential
