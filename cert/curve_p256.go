package cert

import (
	"crypto"
	"crypto/ecdh"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"

	"github.com/slackhq/nebula/cert/p256"
)

// Curve_P256 agrees on keys with ECDH and signs with ECDSA, both on NIST P-256.
func init() {
	curves[Curve_P256] = &curveInfo{
		flags:        []string{"P256"},
		v1:           true,
		fipsApproved: true,
		hash:         crypto.SHA256,

		// Existing blocklists hold these fingerprints, so they keep the signature.
		signatureInFingerprint: true,

		publicKeyBanner:                  P256PublicKeyBanner,
		privateKeyBanner:                 P256PrivateKeyBanner,
		signingPublicKeyBanner:           ECDSAP256PublicKeyBanner,
		signingPrivateKeyBanner:          ECDSAP256PrivateKeyBanner,
		encryptedSigningPrivateKeyBanner: EncryptedECDSAP256PrivateKeyBanner,

		// Public keys are uncompressed points, private keys raw scalars.
		publicKeySize:         65,
		privateKeySize:        32,
		signingPublicKeySize:  65,
		signingPrivateKeySize: 32,
		signingKeyName:        "ECDSA P256",

		verify: func(pk, m, sig []byte) bool {
			pubKey, err := ecdsa.ParseUncompressedPublicKey(elliptic.P256(), pk)
			if err != nil {
				return false
			}
			hashed := sha256.Sum256(m)
			return ecdsa.VerifyASN1(pubKey, hashed[:], sig)
		},
		signer: func(sk []byte) (SignerLambda, error) {
			pk, err := ecdsa.ParseRawPrivateKey(elliptic.P256(), sk)
			if err != nil {
				return nil, err
			}
			return func(m []byte) ([]byte, error) {
				// We need to hash first for ECDSA
				// - https://pkg.go.dev/crypto/ecdsa#SignASN1
				hashed := sha256.Sum256(m)
				return ecdsa.SignASN1(rand.Reader, pk, hashed[:])
			}, nil
		},
		normalize:          p256.Normalize,
		alternateSignature: p256.Swap,
		signingPublicKey:   p256PublicKey,
		publicKey:          p256PublicKey,
		// A host's and a CA's key are both an uncompressed point; whether it is on the curve is left to its first use.
		checkPublicKey:  func(_ bool, pk []byte) bool { return len(pk) == 65 },
		generateKeypair: p256Keypair,
		generateSigningKeypair: func() (pub, priv []byte, err error) {
			// ecdh.PrivateKey lets us get at the encoded bytes, even though we aren't using ECDH here.
			key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
			if err != nil {
				return nil, nil, err
			}
			eKey, err := key.ECDH()
			if err != nil {
				return nil, nil, err
			}
			return eKey.PublicKey().Bytes(), eKey.Bytes(), nil
		},
	}
}

func p256PublicKey(sk []byte) ([]byte, error) {
	privkey, err := ecdh.P256().NewPrivateKey(sk)
	if err != nil {
		return nil, err
	}
	return privkey.PublicKey().Bytes(), nil
}

func p256Keypair() (pub, priv []byte, err error) {
	k, err := ecdh.P256().GenerateKey(rand.Reader)
	if err != nil {
		return nil, nil, err
	}
	return k.PublicKey().Bytes(), k.Bytes(), nil
}
