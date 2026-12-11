package handshake

import (
	"github.com/flynn/noise"
	"github.com/slackhq/nebula/cert"
)

// Credential holds everything needed to participate in a handshake
// at a given cert version. Version and Curve are read from Cert; the public
// half of the static keypair likewise comes from Cert.PublicKey().
type Credential struct {
	Cert        cert.Certificate  // the certificate
	Bytes       []byte            // pre-marshaled certificate bytes
	privateKey  []byte            // static private key
	publicKey   []byte            // static public key
	cipherSuite noise.CipherSuite // pre-built cipher suite (DH + cipher + hash)
	// kemSuite, only on a curve whose handshakes run a KEM pattern, is the ML-KEM cipher suite bound to the static
	// key, prepared once rather than in every handshake.
	kemSuite noise.CipherSuite
}

// NewCredential creates a Credential with all material needed for handshake
// participation. The cipherSuite should be pre-built by the caller with the
// appropriate DH function, cipher, and hash, as CurveCipherSuite does; on a
// curve with a KEM its cipher and hash also go into the ML-KEM suite.
//
// On a curve with a KEM privateKey is the host key, the KEM seed followed on a
// hybrid curve by the DH private key, matching Cert.PublicKey(); one that does
// not fit the curve is an error.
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
	if s := curveSuites[c.Curve()]; s.withKEM() {
		// The host key is laid out as noise wants it, the KEM seed followed on a hybrid curve by the DH private key.
		sk, err := s.kem.PrepareStaticKey(privateKey)
		if err != nil {
			return nil, err
		}
		hc.kemSuite = sk.CipherSuite(cipherSuite, cipherSuite)
	}
	return hc, nil
}

// buildHandshakeState creates a noise.HandshakeState from this credential,
// an ML-KEM one for a KEM pattern.
func (hc *Credential) buildHandshakeState(initiator bool, info subtypeInfo) (*noise.HandshakeState, error) {
	if info.withKEM {
		return noise.NewKEMHandshakeState(info.kemPattern, noise.Config{
			CipherSuite: hc.kemSuite,
			Initiator:   initiator,
		})
	}
	return noise.NewHandshakeState(noise.Config{
		CipherSuite:   hc.cipherSuite,
		Pattern:       info.pattern,
		Initiator:     initiator,
		StaticKeypair: noise.DHKey{Private: hc.privateKey, Public: hc.publicKey},
	})
}

// WithKEM reports whether the credential's handshakes run a KEM pattern.
func (hc *Credential) WithKEM() bool {
	return hc.kemSuite != nil
}

// GetCredentialFunc returns the handshake credential for the given version,
// or nil if that version is not available.
//
// Implementations must return credentials drawn from a snapshot stable for
// the lifetime of any single Machine. The Machine may call this multiple
// times during a handshake (e.g. when negotiating to the peer's version)
// and assumes the underlying static keypair is consistent across calls.
type GetCredentialFunc func(v cert.Version) *Credential
