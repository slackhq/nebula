package handshake

import (
	"crypto"
	"errors"
	"fmt"

	"github.com/DefinedNet/noise"
	"github.com/slackhq/nebula/cert"
)

var ErrInvalidKEMKey = errors.New("peer sent an invalid ML-KEM encapsulation key")

// curveSuite is what a curve brings to a handshake beyond its certificate.
type curveSuite struct {
	// dh is the curve's DH function, the classical half on a hybrid curve, and dhPKCS11 the one for keys held in a
	// PKCS#11 module, nil when the curve has none.
	dh       noise.DHFunc
	dhPKCS11 noise.DHFunc
	// newKEM, on a hybrid curve, expands a static KEM seed once and returns a function that makes the KEM for one
	// handshake.
	newKEM func(staticSeed []byte) (func() noise.KEMFunc, error)
	// fragmentationRequired marks a curve with a handshake message too big to travel as one packet at all: bigger
	// than the largest datagram nebula reads, udp.MTU. A node on such a curve has to send and reassemble fragments.
	fragmentationRequired bool
}

// curveSuites holds a suite for each curve this version supports. Each curve adds itself from its own file.
var curveSuites = map[cert.Curve]curveSuite{}

// noiseHashes are the noise library's forms of the hashes curves use, see cert.Curve.Hash.
var noiseHashes = map[crypto.Hash]noise.HashFunc{
	crypto.SHA256: noise.HashSHA256,
	crypto.SHA512: noise.HashSHA512,
}

// CurveHash returns the Noise hash of curve, the noise library's form of cert.Curve.Hash.
func CurveHash(curve cert.Curve) (noise.HashFunc, error) {
	h, ok := noiseHashes[curve.Hash()]
	if !ok {
		return nil, fmt.Errorf("unsupported hash for curve %s: %s", curve, curve.Hash())
	}
	return h, nil
}

// CurveRequiresFragmentation reports whether a node on curve can only handshake if it sends and reassembles
// fragments, because one of the curve's handshake messages does not fit any one packet.
func CurveRequiresFragmentation(curve cert.Curve) bool {
	return curveSuites[curve].fragmentationRequired
}

// CurveDH returns the DH function of curve, the classical half on a hybrid curve, for a key in memory or, with
// pkcs11, in a PKCS#11 module.
func CurveDH(curve cert.Curve, pkcs11 bool) (noise.DHFunc, error) {
	s, ok := curveSuites[curve]
	if !ok {
		return nil, fmt.Errorf("unsupported curve: %s", curve)
	}
	if !pkcs11 {
		return s.dh, nil
	}
	if s.dhPKCS11 == nil {
		return nil, fmt.Errorf("pki: %s is not supported with PKCS#11 keys", curve)
	}
	return s.dhPKCS11, nil
}
