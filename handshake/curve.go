package handshake

import (
	"crypto"
	"fmt"

	"github.com/DefinedNet/noise"
	"github.com/slackhq/nebula/cert"
)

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
