package handshake

import (
	"crypto"
	"fmt"

	"github.com/flynn/noise"
	"github.com/slackhq/nebula/cert"
)

// curveSuite is what a curve brings to a handshake beyond its certificate.
type curveSuite struct {
	// dh is the curve's DH function, the classical half on a hybrid curve, and dhPKCS11 the one for keys held in a
	// PKCS#11 module, nil when the curve has none. A curve whose host keys are KEM keys alone has neither.
	dh       noise.DHFunc
	dhPKCS11 noise.DHFunc
	// kem, on a curve whose handshakes run a KEM pattern, is the KEM they run: a hybrid one on a hybrid curve, the KEM
	// key followed by the DH key, and plain ML-KEM on a curve without a DH function. Its keys are laid out as the
	// curve's host keys are.
	kem              noise.KEM
	kemCiphertextLen int
}

// withKEM reports whether the curve's handshakes run a KEM pattern.
func (s curveSuite) withKEM() bool {
	return s.kem.Name() != ""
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

// CurveCipherSuite returns the Noise cipher suite of curve with cipher c and the curve's hash, for a key in memory or,
// with pkcs11, in a PKCS#11 module. Its DH function is the curve's, the classical half on a hybrid curve. A curve
// whose host keys are KEM keys alone has no DH function, and its suite is a KEM suite.
func CurveCipherSuite(curve cert.Curve, pkcs11 bool, c noise.CipherFunc) (noise.CipherSuite, error) {
	s, ok := curveSuites[curve]
	if !ok {
		return nil, fmt.Errorf("unsupported curve: %s", curve)
	}
	hash, err := CurveHash(curve)
	if err != nil {
		return nil, err
	}
	dh := s.dh
	if pkcs11 {
		dh = s.dhPKCS11
		if dh == nil {
			return nil, fmt.Errorf("pki: %s is not supported with PKCS#11 keys", curve)
		}
	}
	if dh == nil {
		return noise.NewKEMCipherSuite(s.kem, c, hash), nil
	}
	return noise.NewCipherSuite(dh, c, hash), nil
}
