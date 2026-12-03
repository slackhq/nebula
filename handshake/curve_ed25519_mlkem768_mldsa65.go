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
)

func init() {
	curveSuites[cert.Curve_Ed25519_MLKEM768_MLDSA65] = curveSuite{
		dh:     noise.DH25519,
		newKEM: newMLKEM768,
	}
}

// kemMLKEM768 is ML-KEM-768 for the noise library's hybrid patterns. Private
// keys are the 64 byte seed, the same form hybrid curve host keys store.
type kemMLKEM768 struct{}

// GenerateKeypair ignores random, crypto/mlkem always draws from crypto/rand.
func (kemMLKEM768) GenerateKeypair(_ io.Reader) (noise.KEMKey, error) {
	dk, err := mlkem.GenerateKey768()
	if err != nil {
		return noise.KEMKey{}, fmt.Errorf("mlkem768: GenerateKey: %w", err)
	}
	return noise.KEMKey{Private: dk.Bytes(), Public: dk.EncapsulationKey().Bytes()}, nil
}

func (kemMLKEM768) Encapsulate(pubkey []byte) ([]byte, []byte, error) {
	ek, err := mlkem.NewEncapsulationKey768(pubkey)
	if err != nil {
		return nil, nil, fmt.Errorf("%w: %w", ErrInvalidKEMKey, err)
	}
	ss, ct := ek.Encapsulate()
	return ct, ss, nil
}

func (kemMLKEM768) Decapsulate(privkey, ciphertext []byte) ([]byte, error) {
	dk, err := mlkem.NewDecapsulationKey768(privkey)
	if err != nil {
		return nil, fmt.Errorf("mlkem768: NewDecapsulationKey: %w", err)
	}
	return dk.Decapsulate(ciphertext)
}

// newMLKEM768 expands a static ML-KEM-768 seed and returns a function making
// the KEM for one handshake.
func newMLKEM768(staticSeed []byte) (func() noise.KEMFunc, error) {
	dk, err := mlkem.NewDecapsulationKey768(staticSeed)
	if err != nil {
		return nil, fmt.Errorf("mlkem768: NewDecapsulationKey: %w", err)
	}
	return func() noise.KEMFunc { return &mlkem768Keys{static: dk, staticSeed: staticSeed} }, nil
}

// mlkem768Keys is kemMLKEM768 for one handshake. It decapsulates with the
// keys it holds expanded, the static one from the Credential and the ephemeral
// one it generated, rather than expanding them again from the seeds noise hands
// back; any other private key is expanded as usual.
type mlkem768Keys struct {
	kemMLKEM768
	static        *mlkem.DecapsulationKey768
	staticSeed    []byte
	ephemeral     *mlkem.DecapsulationKey768
	ephemeralSeed []byte
}

func (k *mlkem768Keys) GenerateKeypair(_ io.Reader) (noise.KEMKey, error) {
	dk, err := mlkem.GenerateKey768()
	if err != nil {
		return noise.KEMKey{}, fmt.Errorf("mlkem768: GenerateKey: %w", err)
	}
	k.ephemeral, k.ephemeralSeed = dk, dk.Bytes()
	return noise.KEMKey{Private: k.ephemeralSeed, Public: dk.EncapsulationKey().Bytes()}, nil
}

func (k *mlkem768Keys) Decapsulate(privkey, ciphertext []byte) ([]byte, error) {
	switch {
	case k.static != nil && subtle.ConstantTimeCompare(privkey, k.staticSeed) == 1:
		return k.static.Decapsulate(ciphertext)
	case k.ephemeral != nil && subtle.ConstantTimeCompare(privkey, k.ephemeralSeed) == 1:
		return k.ephemeral.Decapsulate(ciphertext)
	}
	return k.kemMLKEM768.Decapsulate(privkey, ciphertext)
}

func (kemMLKEM768) PublicKeyLen() int  { return mlkem.EncapsulationKeySize768 }
func (kemMLKEM768) CiphertextLen() int { return mlkem.CiphertextSize768 }
func (kemMLKEM768) KEMName() string    { return "MLKEM768" }
