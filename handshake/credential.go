package handshake

import (
	"crypto"
	"crypto/ecdh"
	"crypto/fips140"
	"fmt"
	"io"

	"github.com/flynn/noise"
	"github.com/slackhq/nebula/cert"
	"github.com/slackhq/nebula/noiseutil"
)

// Credential holds everything needed to participate in a handshake
// at a given cert version. Version and Curve are read from Cert; the public
// half of the static keypair likewise comes from Cert.PublicKey().
type Credential struct {
	Cert        cert.Certificate  // the certificate
	Bytes       []byte            // pre-marshaled certificate bytes
	privateKey  []byte            // static private key (classical curves only)
	publicKey   []byte            // static public key (classical curves only)
	cipherSuite noise.CipherSuite // cipherSuite is the Noise cipher suite used for handshakes
}

// NewCredential creates a Credential with all material needed for handshake
// participation, marshaling c for handshakes and building the Noise cipher
// suite for c.Curve() with cipher for an in-memory static key.
//
// On a curve with a KEM, privateKey is the host key, the KEM seed followed on a
// hybrid curve by the DH private key, matching Cert.PublicKey(), and is prepared
// once into the static-key-bound ML-KEM suite.
func NewCredential(c cert.Certificate, privateKey []byte, cipher noise.CipherFunc) (*Credential, error) {
	return newCredential(c, privateKey, cipher, false)
}

// NewHardwareCredential creates a Credential backed by a PKCS#11 hardware key.
// Curves that do not support PKCS#11 keys (including all KEM curves) return an error.
func NewHardwareCredential(c cert.Certificate, privateKey []byte, cipher noise.CipherFunc) (*Credential, error) {
	return newCredential(c, privateKey, cipher, true)
}

func curveToHash(curve cert.Curve) (noise.HashFunc, error) {
	switch curve.Hash() {
	case crypto.SHA256:
		return noise.HashSHA256, nil
	case crypto.SHA512:
		return noise.HashSHA512, nil
	default:
		return nil, fmt.Errorf("curve %s does not have a noise hash assignment", curve)
	}
}

func curveToKEM(curve cert.Curve) (noise.KEM, error) {
	switch curve {
	case cert.Curve_Ed25519_MLKEM768_MLDSA65:
		return noise.MLKEM768.WithDH(hybridDH25519{noise.DH25519}), nil
	case cert.Curve_P384_MLKEM1024_MLDSA87:
		// noise.P384 is P-384 ECDH with compact public keys (the x coordinate alone), matching the curve's host keys.
		return noise.MLKEM1024.WithDH(noise.P384), nil
	case cert.Curve_MLKEM1024_MLDSA87:
		return noise.MLKEM1024, nil
	default:
		return noise.KEM{}, fmt.Errorf("curve %s does not support KEM", curve)
	}
}

func curveToDHFunc(curve cert.Curve, pkcs11 bool) (noise.DHFunc, error) {
	switch curve {
	case cert.Curve_CURVE25519:
		if pkcs11 {
			return nil, fmt.Errorf("curve %s is not supported with PKCS#11 keys", curve)
		}
		return noise.DH25519, nil
	case cert.Curve_P256:
		if pkcs11 {
			return noiseutil.DHP256PKCS11, nil
		}
		return noiseutil.DHP256, nil
	default:
		return nil, fmt.Errorf("curve %s does not have DHFunc", curve)
	}
}

func newCredential(c cert.Certificate, privateKey []byte, cipher noise.CipherFunc, pkcs11 bool) (*Credential, error) {
	curve := c.Curve()
	hash, err := curveToHash(curve)
	if err != nil {
		return nil, err
	}

	hsBytes, err := c.MarshalForHandshakes()
	if err != nil {
		return nil, fmt.Errorf("error marshalling certificate for handshake: %w", err)
	}

	hc := &Credential{
		Cert:  c,
		Bytes: hsBytes,
	}
	if curve.KEM() {
		if pkcs11 {
			return nil, fmt.Errorf("curve %s is not supported with PKCS#11 keys", curve)
		}
		kem, err := curveToKEM(curve)
		if err != nil {
			return nil, err
		}
		// The host key is laid out as noise wants it, the KEM seed followed on a hybrid curve by the DH private key.
		sk, err := kem.PrepareStaticKey(privateKey)
		if err != nil {
			return nil, err
		}
		hc.cipherSuite = sk.CipherSuite(cipher, hash)
	} else {
		dh, err := curveToDHFunc(curve, pkcs11)
		if err != nil {
			return nil, err
		}
		hc.privateKey = privateKey
		hc.publicKey = c.PublicKey()
		hc.cipherSuite = noise.NewCipherSuite(dh, cipher, hash)
	}
	return hc, nil
}

// GetCredentialFunc returns the handshake credential for the given version,
// or nil if that version is not available.
//
// Implementations must return credentials drawn from a snapshot stable for
// the lifetime of any single Machine. The Machine may call this multiple
// times during a handshake (e.g. when negotiating to the peer's version)
// and assumes the underlying static keypair is consistent across calls.
type GetCredentialFunc func(v cert.Version) *Credential

// hybridDH25519 lets noise.DH25519 be the classical half of an ML-KEM hybrid,
// adding the methods noise.HybridDH needs beyond noise.DHFunc.
type hybridDH25519 struct{ noise.DHFunc }

func (hybridDH25519) PrivateKeyLen() int { return 32 }
func (hybridDH25519) PublicKeyLen() int  { return 32 }

func (hybridDH25519) PublicKey(private []byte) ([]byte, error) {
	var k *ecdh.PrivateKey
	var err error
	fips140.WithoutEnforcement(func() { // Hybrid of ML-KEM, which is Approved.
		k, err = ecdh.X25519().NewPrivateKey(private)
	})
	if err != nil {
		return nil, fmt.Errorf("x25519: %w", err)
	}
	return k.PublicKey().Bytes(), nil
}

func (hybridDH25519) ValidatePublicKey(public []byte) error {
	var err error
	fips140.WithoutEnforcement(func() { // Hybrid of ML-KEM, which is Approved.
		_, err = ecdh.X25519().NewPublicKey(public)
	})
	if err != nil {
		return fmt.Errorf("x25519: %w", err)
	}
	return nil
}

func (s hybridDH25519) GenerateKeypair(rng io.Reader) (dhKey noise.DHKey, err error) {
	fips140.WithoutEnforcement(func() { // Hybrid of ML-KEM, which is Approved.
		dhKey, err = s.DHFunc.GenerateKeypair(rng)
	})
	return dhKey, err
}

func (s hybridDH25519) DH(privkey, pubkey []byte) (res []byte, err error) {
	fips140.WithoutEnforcement(func() { // Hybrid of ML-KEM, which is Approved.
		res, err = s.DHFunc.DH(privkey, pubkey)
	})
	return res, err
}
