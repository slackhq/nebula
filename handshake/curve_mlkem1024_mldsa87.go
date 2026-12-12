package handshake

import (
	"crypto/mlkem"

	"github.com/flynn/noise"
	"github.com/slackhq/nebula/cert"
)

// The curve has no DH function: its handshakes run ML-KEM-1024 alone.
func init() {
	curveSuites[cert.Curve_MLKEM1024_MLDSA87] = curveSuite{
		kem:              noise.MLKEM1024,
		kemCiphertextLen: mlkem.CiphertextSize1024,
	}
}
