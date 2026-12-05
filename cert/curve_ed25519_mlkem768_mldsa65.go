//go:build !fips140v1.0

// The FIPS 140-3 Go Cryptographic Module v1.0.0 has no ML-DSA, so builds against it leave this curve out.

package cert

import (
	"crypto"
	"crypto/ecdh"
	"crypto/ed25519"
	"crypto/fips140"
	"crypto/mldsa"
	"crypto/mlkem"
	"crypto/rand"
)

// Curve_Ed25519_MLKEM768_MLDSA65 uses the existing v2 certificate fields. Each key and signature is the concatenation
// of two fixed-size values, post-quantum part first, with no length prefix or other framing.
//
//	Value             Stored in             Layout                                     Bytes
//	Host public key   publicKey (host)      ML-KEM-768 encapsulation key || X25519     1184 + 32 = 1216
//	CA public key     publicKey (CA)        ML-DSA-65 public key || Ed25519            1952 + 32 = 1984
//	Signature         signature             ML-DSA-65 signature || Ed25519 signature   3309 + 64 = 3373
//	Host private key  PEM file              ML-KEM-768 seed || X25519 scalar             64 + 32 =   96
//	CA private key    PEM file              ML-DSA-65 seed || Ed25519 seed               32 + 32 =   64
//
// The host key layout is X25519MLKEM768 from draft-ietf-tls-ecdhe-mlkem (§4.1). The CA key and signature layouts are
// id-MLDSA65-Ed25519-SHA512 from RFC 10073 (§4.1, §4.2, §4.3), so the RFC's test vectors apply.
//
// To sign message M, both algorithms sign M' (RFC 10073 §3.2, see compositeMessage) with an empty ctx:
//
//	M' = "CompositeAlgorithmSignatures2025" || "COMPSIG-MLDSA65-Ed25519-SHA512" || 0x00 || SHA-512(M)
//
// ML-DSA-65 signs M' with the label as its context, Ed25519 signs M' directly. A signature is valid only if both parts
// verify. M is the same v2 signing input as on other curves.
//
// The handshake needs the X25519 and ML-KEM keys separately. splitPublicKey, joinPublicKey and splitPrivateKey convert
// between the certificate layout and the separate keys.

func init() {
	curves[Curve_Ed25519_MLKEM768_MLDSA65] = &curveInfo{
		flags:        []string{"Ed25519-MLKEM768-MLDSA65"},
		hybrid:       true,
		fipsApproved: true,
		// SHA-512 throughout, as the composite signature's pre-hash: a fingerprint's collision resistance is then 256
		// bits (NIST SP 800-57 Part 1 Rev. 5, Table 3), where SHA-256's 128 would sit below ML-DSA-65's category 3.
		hash: crypto.SHA512,

		publicKeyBanner:                  "NEBULA X25519MLKEM768 PUBLIC KEY",
		privateKeyBanner:                 "NEBULA X25519MLKEM768 PRIVATE KEY",
		signingPublicKeyBanner:           "NEBULA MLDSA65 ED25519 PUBLIC KEY",
		signingPrivateKeyBanner:          "NEBULA MLDSA65 ED25519 PRIVATE KEY",
		encryptedSigningPrivateKeyBanner: "NEBULA MLDSA65 ED25519 ENCRYPTED PRIVATE KEY",

		publicKeySize:         x25519MLKEM768PublicKeySize,
		privateKeySize:        x25519MLKEM768PrivateKeySize,
		signingPublicKeySize:  mldsa65Ed25519SigningPublicKeySize,
		signingPrivateKeySize: mldsa65Ed25519SigningPrivateKeySize,
		signingKeyName:        "ML-DSA-65 Ed25519",

		verify:                 mldsa65Ed25519Verify,
		signer:                 mldsa65Ed25519Signer,
		signingPublicKey:       mldsa65Ed25519SigningPublicKey,
		publicKey:              x25519MLKEM768PublicKey,
		checkPublicKey:         x25519MLKEM768CheckPublicKey,
		generateKeypair:        x25519MLKEM768GenerateKeypair,
		generateSigningKeypair: mldsa65Ed25519GenerateSigningKeypair,

		// The certificate puts ML-KEM first, as X25519MLKEM768 does; noise and the DH function want X25519 alone.
		splitPublicKey: func(pk []byte) (dh, ek []byte) {
			return pk[mlkem.EncapsulationKeySize768:], pk[:mlkem.EncapsulationKeySize768]
		},
		joinPublicKey: func(dh, ek []byte) []byte {
			return append(append(make([]byte, 0, len(ek)+len(dh)), ek...), dh...)
		},
		splitPrivateKey: func(sk []byte) (dh, seed []byte) {
			return sk[mlkem.SeedSize:], sk[:mlkem.SeedSize]
		},
	}
}

// Sizes of the values described above.
const (
	x25519KeySize = 32

	// x25519MLKEM768PublicKeySize is a host's public key: the ML-KEM-768 encapsulation key followed by the X25519 key,
	// the order of X25519MLKEM768 in draft-ietf-tls-ecdhe-mlkem (§4.1), which is ML-KEM first for historical reasons.
	x25519MLKEM768PublicKeySize = mlkem.EncapsulationKeySize768 + x25519KeySize
	// x25519MLKEM768PrivateKeySize is a host's private key: the ML-KEM-768 seed followed by the X25519 scalar.
	x25519MLKEM768PrivateKeySize = mlkem.SeedSize + x25519KeySize
	// mldsa65Ed25519SigningPublicKeySize is a CA's public key: the ML-DSA-65 key followed by the Ed25519 key, as RFC
	// 10073 serializes a composite key (§4.1).
	mldsa65Ed25519SigningPublicKeySize = mldsa.MLDSA65PublicKeySize + ed25519.PublicKeySize
	// mldsa65Ed25519SigningPrivateKeySize is a CA's private key: the ML-DSA-65 seed followed by the Ed25519 seed, the
	// order of RFC 10073 §4.2 and the forms of its Appendix B.
	mldsa65Ed25519SigningPrivateKeySize = mldsa.PrivateKeySize + ed25519.SeedSize
	// mldsa65Ed25519SignatureSize is a composite signature: the ML-DSA-65 signature followed by the Ed25519 one (RFC
	// 10073 §4.3).
	mldsa65Ed25519SignatureSize = mldsa.MLDSA65SignatureSize + ed25519.SignatureSize
)

// mldsa65Ed25519Label is the Label of id-MLDSA65-Ed25519-SHA512, RFC 10073 §6 (OID 1.3.6.1.5.5.7.6.48).
const mldsa65Ed25519Label = "COMPSIG-MLDSA65-Ed25519-SHA512"

// mldsa65Ed25519Verify checks a composite signature, mldsaSig || ed25519Sig, of m by a composite public key,
// mldsaPK || ed25519PK, as RFC 10073 §3.3 does. Both halves must verify. Ed25519 here is pure Ed25519 over M', whose s
// crypto/ed25519 requires be canonical, so no signature has a twin that would give the certificate a second
// fingerprint.
func mldsa65Ed25519Verify(pk, m, sig []byte) bool {
	if len(pk) != mldsa65Ed25519SigningPublicKeySize || len(sig) != mldsa65Ed25519SignatureSize {
		return false
	}
	mldsaPK, err := mldsa.NewPublicKey(mldsa.MLDSA65(), pk[:mldsa.MLDSA65PublicKeySize])
	if err != nil {
		return false
	}
	mp := compositeMessage(mldsa65Ed25519Label, m)
	if mldsa.Verify(mldsaPK, mp, sig[:mldsa.MLDSA65SignatureSize], &mldsa.Options{Context: mldsa65Ed25519Label}) != nil {
		return false
	}
	return ed25519.Verify(pk[mldsa.MLDSA65PublicKeySize:], mp, sig[mldsa.MLDSA65SignatureSize:])
}

// mldsa65Ed25519Signer returns a SignerLambda that signs messages with a composite private key, mldsaSeed ||
// ed25519Seed, as id-MLDSA65-Ed25519-SHA512 (RFC 10073 §3.2): ML-DSA-65 over M' with the label as its context, then
// Ed25519 over M'.
func mldsa65Ed25519Signer(sk []byte) (SignerLambda, error) {
	if len(sk) != mldsa65Ed25519SigningPrivateKeySize {
		return nil, ErrInvalidPrivateKey
	}
	mldsaSK, err := mldsa.NewPrivateKey(mldsa.MLDSA65(), sk[:mldsa.PrivateKeySize])
	if err != nil {
		return nil, err
	}
	edSK := ed25519.NewKeyFromSeed(sk[mldsa.PrivateKeySize:])
	return func(m []byte) ([]byte, error) {
		mp := compositeMessage(mldsa65Ed25519Label, m)
		mldsaSig, err := mldsaSK.Sign(rand.Reader, mp, &mldsa.Options{Context: mldsa65Ed25519Label})
		if err != nil {
			return nil, err
		}
		return append(mldsaSig, ed25519.Sign(edSK, mp)...), nil
	}, nil
}

// mldsa65Ed25519SigningPublicKey derives a CA's composite public key from its private key.
func mldsa65Ed25519SigningPublicKey(sk []byte) ([]byte, error) {
	if len(sk) != mldsa65Ed25519SigningPrivateKeySize {
		return nil, ErrInvalidPrivateKey
	}
	mldsaSK, err := mldsa.NewPrivateKey(mldsa.MLDSA65(), sk[:mldsa.PrivateKeySize])
	if err != nil {
		return nil, err
	}
	edPK := ed25519.NewKeyFromSeed(sk[mldsa.PrivateKeySize:]).Public().(ed25519.PublicKey)
	return append(mldsaSK.PublicKey().Bytes(), edPK...), nil
}

// x25519MLKEM768PublicKey derives a host's public key from its private key.
func x25519MLKEM768PublicKey(sk []byte) ([]byte, error) {
	if len(sk) != x25519MLKEM768PrivateKeySize {
		return nil, ErrInvalidPrivateKey
	}
	dk, err := mlkem.NewDecapsulationKey768(sk[:mlkem.SeedSize])
	if err != nil {
		return nil, err
	}

	var xSK *ecdh.PrivateKey
	fips140.WithoutEnforcement(func() { // Hybrid of ML-KEM, which is Approved.
		xSK, err = ecdh.X25519().NewPrivateKey(sk[mlkem.SeedSize:])
	})
	if err != nil {
		return nil, err
	}
	return append(dk.EncapsulationKey().Bytes(), xSK.PublicKey().Bytes()...), nil
}

// x25519MLKEM768CheckPublicKey reports whether a host's or CA's public key is well formed.
func x25519MLKEM768CheckPublicKey(isCA bool, pk []byte) bool {
	if isCA {
		if len(pk) != mldsa65Ed25519SigningPublicKeySize {
			return false
		}
		_, err := mldsa.NewPublicKey(mldsa.MLDSA65(), pk[:mldsa.MLDSA65PublicKeySize])
		return err == nil
	}
	if len(pk) != x25519MLKEM768PublicKeySize {
		return false
	}
	_, err := mlkem.NewEncapsulationKey768(pk[:mlkem.EncapsulationKeySize768])
	return err == nil
}

// x25519MLKEM768GenerateKeypair makes a host keypair.
func x25519MLKEM768GenerateKeypair() (pub, priv []byte, err error) {
	dk, err := mlkem.GenerateKey768()
	if err != nil {
		return nil, nil, err
	}
	var xSK *ecdh.PrivateKey
	fips140.WithoutEnforcement(func() { // Hybrid of ML-KEM, which is Approved.
		xSK, err = ecdh.X25519().GenerateKey(rand.Reader)
	})
	if err != nil {
		return nil, nil, err
	}
	pub = append(dk.EncapsulationKey().Bytes(), xSK.PublicKey().Bytes()...)
	priv = append(dk.Bytes(), xSK.Bytes()...)
	return pub, priv, nil
}

// mldsa65Ed25519GenerateSigningKeypair makes a CA keypair.
func mldsa65Ed25519GenerateSigningKeypair() (pub, priv []byte, err error) {
	mldsaSK, err := mldsa.GenerateKey(mldsa.MLDSA65())
	if err != nil {
		return nil, nil, err
	}
	edPK, edSK, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		return nil, nil, err
	}
	pub = append(mldsaSK.PublicKey().Bytes(), edPK...)
	priv = append(mldsaSK.Bytes(), edSK.Seed()...)
	return pub, priv, nil
}
