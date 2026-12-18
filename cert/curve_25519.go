package cert

import (
	"crypto"
	"crypto/ecdh"
	"crypto/ed25519"
	"crypto/rand"

	"golang.org/x/crypto/curve25519"
)

// Curve_CURVE25519 agrees on keys with X25519 and signs with Ed25519.
func init() {
	curves[Curve_CURVE25519] = &curveInfo{
		flags:        []string{"25519", "X25519", "Curve25519", "CURVE25519"},
		v1:           true,
		fipsApproved: false,
		hash:         crypto.SHA256,

		// Existing blocklists hold these fingerprints, so they keep the signature.
		signatureInFingerprint: true,

		publicKeyBanner:                  X25519PublicKeyBanner,
		privateKeyBanner:                 X25519PrivateKeyBanner,
		signingPublicKeyBanner:           Ed25519PublicKeyBanner,
		signingPrivateKeyBanner:          Ed25519PrivateKeyBanner,
		encryptedSigningPrivateKeyBanner: EncryptedEd25519PrivateKeyBanner,

		publicKeySize:         curve25519.PointSize,
		privateKeySize:        curve25519.ScalarSize,
		signingPublicKeySize:  ed25519.PublicKeySize,
		signingPrivateKeySize: ed25519.PrivateKeySize,
		signingKeyName:        "Ed25519",

		verify: func(pk, m, sig []byte) bool {
			if len(pk) != ed25519.PublicKeySize {
				return false //avoids a panic internal to ed25519
			}
			return ed25519.Verify(pk, m, sig)
		},
		signer: func(sk []byte) (SignerLambda, error) {
			if len(sk) != ed25519.PrivateKeySize {
				return nil, ErrInvalidPrivateKey
			}
			return func(m []byte) ([]byte, error) {
				return ed25519.Sign(sk, m), nil
			}, nil
		},
		signingPublicKey: func(sk []byte) ([]byte, error) {
			// the call to Public below will panic slice bounds out of range otherwise
			if len(sk) != ed25519.PrivateKeySize {
				return nil, ErrInvalidPrivateKey
			}
			return ed25519.PrivateKey(sk).Public().(ed25519.PublicKey), nil
		},
		publicKey: func(sk []byte) ([]byte, error) {
			return curve25519.X25519(sk, curve25519.Basepoint)
		},
		// Every 32 bytes are a public key to X25519 and are left to Ed25519 to refuse, so the length is all there is.
		checkPublicKey: func(isCA bool, pk []byte) bool {
			if isCA {
				return len(pk) == ed25519.PublicKeySize
			}
			return len(pk) == curve25519.PointSize
		},
		generateKeypair: func() (pub, priv []byte, err error) {
			k, err := ecdh.X25519().GenerateKey(rand.Reader)
			if err != nil {
				return nil, nil, err
			}
			return k.PublicKey().Bytes(), k.Bytes(), nil
		},
		generateSigningKeypair: func() (pub, priv []byte, err error) {
			return ed25519.GenerateKey(rand.Reader)
		},
	}
}
