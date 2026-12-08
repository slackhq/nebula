//go:build !fips140v1.0

// The FIPS 140-3 Go Cryptographic Module v1.0.0 has no ML-DSA, so builds against it leave this curve out.

package handshake

import (
	"crypto/ecdh"
	"fmt"

	"github.com/flynn/noise"
	"github.com/slackhq/nebula/cert"
)

func init() {
	curveSuites[cert.Curve_Ed25519_MLKEM768_MLDSA65] = curveSuite{
		dh:  noise.DH25519,
		kem: noise.MLKEM768.WithDH(hybridDH25519{noise.DH25519}),
	}
}

// hybridDH25519 lets noise.DH25519 be the classical half of an ML-KEM hybrid,
// adding the methods noise.HybridDH needs beyond noise.DHFunc.
type hybridDH25519 struct{ noise.DHFunc }

func (hybridDH25519) PrivateKeyLen() int { return 32 }
func (hybridDH25519) PublicKeyLen() int  { return 32 }

func (hybridDH25519) PublicKey(private []byte) ([]byte, error) {
	k, err := ecdh.X25519().NewPrivateKey(private)
	if err != nil {
		return nil, fmt.Errorf("x25519: %w", err)
	}
	return k.PublicKey().Bytes(), nil
}

func (hybridDH25519) ValidatePublicKey(public []byte) error {
	if _, err := ecdh.X25519().NewPublicKey(public); err != nil {
		return fmt.Errorf("x25519: %w", err)
	}
	return nil
}
