//go:build !fips140v1.0

// The FIPS 140-3 Go Cryptographic Module v1.0.0 has no ML-DSA, so builds against it leave this curve out.

package handshake

import (
	"crypto/mlkem"
	"crypto/subtle"
	"fmt"
	"io"

	"github.com/DefinedNet/noise"
	"github.com/slackhq/nebula/cert"
	"github.com/slackhq/nebula/noiseutil"
)

func init() {
	curveSuites[cert.Curve_Ed25519_MLKEM768_MLDSA65] = curveSuite{
		dh:     noiseutil.DH25519Hybrid,
		newKEM: newMLKEM768,
	}
}

// mlkem768 is ML-KEM-768 for one handshake of the noise library's hybrid
// patterns. Private keys are the 64 byte seed, the same form hybrid curve host
// keys store. It decapsulates with the keys it holds expanded, the static one
// from the Credential and the ephemeral one it generated, rather than expanding
// them again from the seeds noise hands back.
type mlkem768 struct {
	static        *mlkem.DecapsulationKey768
	staticSeed    []byte
	ephemeral     *mlkem.DecapsulationKey768
	ephemeralSeed []byte
}

// newMLKEM768 expands a static ML-KEM-768 seed and returns a function making
// the KEM for one handshake.
func newMLKEM768(staticSeed []byte) (func() noise.KEMFunc, error) {
	dk, err := mlkem.NewDecapsulationKey768(staticSeed)
	if err != nil {
		return nil, fmt.Errorf("mlkem768: NewDecapsulationKey: %w", err)
	}
	return func() noise.KEMFunc { return &mlkem768{static: dk, staticSeed: staticSeed} }, nil
}

// GenerateKeypair ignores random, crypto/mlkem always draws from crypto/rand.
func (k *mlkem768) GenerateKeypair(_ io.Reader) (noise.KEMKey, error) {
	dk, err := mlkem.GenerateKey768()
	if err != nil {
		return noise.KEMKey{}, fmt.Errorf("mlkem768: GenerateKey: %w", err)
	}
	k.ephemeral, k.ephemeralSeed = dk, dk.Bytes()
	return noise.KEMKey{Private: k.ephemeralSeed, Public: dk.EncapsulationKey().Bytes()}, nil
}

func (*mlkem768) Encapsulate(pubkey []byte) ([]byte, []byte, error) {
	ek, err := mlkem.NewEncapsulationKey768(pubkey)
	if err != nil {
		return nil, nil, fmt.Errorf("%w: %w", ErrInvalidKEMKey, err)
	}
	ss, ct := ek.Encapsulate()
	return ct, ss, nil
}

func (k *mlkem768) Decapsulate(privkey, ciphertext []byte) ([]byte, error) {
	switch {
	case subtle.ConstantTimeCompare(privkey, k.staticSeed) == 1:
		return k.static.Decapsulate(ciphertext)
	case k.ephemeral != nil && subtle.ConstantTimeCompare(privkey, k.ephemeralSeed) == 1:
		return k.ephemeral.Decapsulate(ciphertext)
	}
	dk, err := mlkem.NewDecapsulationKey768(privkey)
	if err != nil {
		return nil, fmt.Errorf("mlkem768: NewDecapsulationKey: %w", err)
	}
	return dk.Decapsulate(ciphertext)
}

func (*mlkem768) PublicKeyLen() int  { return mlkem.EncapsulationKeySize768 }
func (*mlkem768) CiphertextLen() int { return mlkem.CiphertextSize768 }
func (*mlkem768) KEMName() string    { return "MLKEM768" }
