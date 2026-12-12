package handshake

import (
	"crypto/mlkem"

	"github.com/flynn/noise"
	"github.com/slackhq/nebula/cert"
)

// noise.P384 is P-384 ECDH with compact public keys, the x coordinate alone, the form the curve's host keys hold.
func init() {
	curveSuites[cert.Curve_P384_MLKEM1024_MLDSA87] = curveSuite{
		dh:               noise.P384,
		kem:              noise.MLKEM1024.WithDH(noise.P384),
		kemCiphertextLen: mlkem.CiphertextSize1024 + noise.P384.DHLen(),
	}
}
