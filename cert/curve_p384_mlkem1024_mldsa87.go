//go:build !fips140v1.0

// The FIPS 140-3 Go Cryptographic Module v1.0.0 has no ML-DSA, so builds against it leave this curve out.

package cert

import (
	"crypto"
	"crypto/ecdh"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/mldsa"
	"crypto/mlkem"
	"crypto/rand"
	"crypto/sha512"
	"errors"
	"fmt"
	"math/big"

	"golang.org/x/crypto/cryptobyte"
	"golang.org/x/crypto/cryptobyte/asn1"
)

func init() {
	curves[Curve_P384_MLKEM1024_MLDSA87] = &curveInfo{
		flags:  []string{"P384-MLKEM1024-MLDSA87"},
		hybrid: true,
		// Every algorithm is FIPS approved: P-384 ECDH and ECDSA, ML-KEM-1024, ML-DSA-87 and SHA-512.
		fipsApproved: true,
		// SHA-512 throughout, as CNSA 2.0 asks: a fingerprint's collision resistance is then 256 bits (NIST SP 800-57
		// Part 1 Rev. 5, Table 3), as for the curve's category 5 algorithms.
		hash: crypto.SHA512,

		publicKeyBanner:                  "NEBULA P384 MLKEM1024 PUBLIC KEY",
		privateKeyBanner:                 "NEBULA P384 MLKEM1024 PRIVATE KEY",
		signingPublicKeyBanner:           "NEBULA MLDSA87 ECDSA P384 PUBLIC KEY",
		signingPrivateKeyBanner:          "NEBULA MLDSA87 ECDSA P384 PRIVATE KEY",
		encryptedSigningPrivateKeyBanner: "NEBULA MLDSA87 ECDSA P384 ENCRYPTED PRIVATE KEY",

		publicKeySize:         p384MLKEM1024PublicKeySize,
		privateKeySize:        p384MLKEM1024PrivateKeySize,
		signingPublicKeySize:  mldsa87P384SigningPublicKeySize,
		signingPrivateKeySize: mldsa87P384SigningPrivateKeySize,
		signingKeyName:        "ML-DSA-87 ECDSA P384",

		verify:                 mldsa87P384Verify,
		signer:                 mldsa87P384Signer,
		normalize:              mldsa87P384Normalize,
		signingPublicKey:       mldsa87P384SigningPublicKey,
		publicKey:              p384MLKEM1024PublicKey,
		checkPublicKey:         p384MLKEM1024CheckPublicKey,
		generateKeypair:        p384MLKEM1024GenerateKeypair,
		generateSigningKeypair: mldsa87P384GenerateSigningKeypair,

		// The certificate puts the P-384 point first, as SecP384r1MLKEM1024 does, the same order noise uses.
		splitPublicKey: func(pk []byte) (dh, ek []byte) {
			return pk[:p384PointSize], pk[p384PointSize:]
		},
		joinPublicKey: func(dh, ek []byte) []byte {
			return append(append(make([]byte, 0, len(dh)+len(ek)), dh...), ek...)
		},
		splitPrivateKey: func(sk []byte) (dh, seed []byte) {
			return sk[:p384ScalarSize], sk[p384ScalarSize:]
		},
	}
}

// Sizes of Curve_P384_MLKEM1024_MLDSA87. A host key agrees on keys with P-384 ECDH and ML-KEM-1024, the pairing
// draft-ietf-tls-ecdhe-mlkem calls SecP384r1MLKEM1024. A CA key signs with the composite of ML-DSA-87 and ECDSA P-384,
// id-MLDSA87-ECDSA-P384-SHA512 of RFC 10073. Every algorithm is in CNSA 1.0 or 2.0. Public keys and signatures are laid
// out as their specifications say, so the RFC 10073 test vectors apply; private keys are nebula's own, raw scalars as
// for P256.
const (
	p384PointSize  = 97 // uncompressed
	p384ScalarSize = 48

	// p384MLKEM1024PublicKeySize is a host's public key: the P-384 point followed by the ML-KEM-1024 encapsulation key,
	// the order of SecP384r1MLKEM1024 in draft-ietf-tls-ecdhe-mlkem (§4.1).
	p384MLKEM1024PublicKeySize = p384PointSize + mlkem.EncapsulationKeySize1024
	// p384MLKEM1024PrivateKeySize is a host's private key: the P-384 scalar followed by the ML-KEM-1024 seed.
	p384MLKEM1024PrivateKeySize = p384ScalarSize + mlkem.SeedSize
	// mldsa87P384SigningPublicKeySize is a CA's public key: the ML-DSA-87 key followed by the P-384 point, as RFC 10073
	// serializes a composite key (§4.1).
	mldsa87P384SigningPublicKeySize = mldsa.MLDSA87PublicKeySize + p384PointSize
	// mldsa87P384SigningPrivateKeySize is a CA's private key: the ML-DSA-87 seed followed by the P-384 scalar, the order
	// of RFC 10073 §4.2, with the scalar raw rather than an RFC 5915 ECPrivateKey.
	mldsa87P384SigningPrivateKeySize = mldsa.PrivateKeySize + p384ScalarSize
)

// mldsa87P384Label is the Label of id-MLDSA87-ECDSA-P384-SHA512, RFC 10073 §6 (OID 1.3.6.1.5.5.7.6.49).
const mldsa87P384Label = "COMPSIG-MLDSA87-ECDSA-P384-SHA512"

// mldsa87P384Verify checks a composite signature, mldsaSig || ecdsaSig, of m by a composite public key,
// mldsaPK || P-384 point, as RFC 10073 §3.3 does. Both halves must verify, and the ECDSA one must be low-s: its high-s
// twin is just as valid, and would give the certificate a second fingerprint.
func mldsa87P384Verify(pk, m, sig []byte) bool {
	if len(pk) != mldsa87P384SigningPublicKeySize || len(sig) <= mldsa.MLDSA87SignatureSize {
		return false
	}
	mldsaPK, err := mldsa.NewPublicKey(mldsa.MLDSA87(), pk[:mldsa.MLDSA87PublicKeySize])
	if err != nil {
		return false
	}
	ecPK, err := ecdsa.ParseUncompressedPublicKey(elliptic.P384(), pk[mldsa.MLDSA87PublicKeySize:])
	if err != nil {
		return false
	}
	mldsaSig, ecSig := sig[:mldsa.MLDSA87SignatureSize], sig[mldsa.MLDSA87SignatureSize:]
	if !p384LowS(ecSig) {
		return false
	}
	mp := compositeMessage(mldsa87P384Label, m)
	if mldsa.Verify(mldsaPK, mp, mldsaSig, &mldsa.Options{Context: mldsa87P384Label}) != nil {
		return false
	}
	h := sha512.Sum384(mp)
	return ecdsa.VerifyASN1(ecPK, h[:], ecSig)
}

// mldsa87P384Signer returns a SignerLambda that signs messages with a composite private key, mldsaSeed || P-384
// scalar, as id-MLDSA87-ECDSA-P384-SHA512 (RFC 10073 §3.2): ML-DSA-87 over M' with the label as its context, then
// ECDSA P-384 with SHA-384 over M'. SignWith brings the ECDSA half to low-s, as it does for any signer.
func mldsa87P384Signer(sk []byte) (SignerLambda, error) {
	if len(sk) != mldsa87P384SigningPrivateKeySize {
		return nil, ErrInvalidPrivateKey
	}
	mldsaSK, err := mldsa.NewPrivateKey(mldsa.MLDSA87(), sk[:mldsa.PrivateKeySize])
	if err != nil {
		return nil, err
	}
	ecSK, err := ecdsa.ParseRawPrivateKey(elliptic.P384(), sk[mldsa.PrivateKeySize:])
	if err != nil {
		return nil, err
	}
	return func(m []byte) ([]byte, error) {
		mp := compositeMessage(mldsa87P384Label, m)
		mldsaSig, err := mldsaSK.Sign(rand.Reader, mp, &mldsa.Options{Context: mldsa87P384Label})
		if err != nil {
			return nil, err
		}
		h := sha512.Sum384(mp)
		ecSig, err := ecSK.Sign(rand.Reader, h[:], crypto.SHA384)
		if err != nil {
			return nil, err
		}
		return append(mldsaSig, ecSig...), nil
	}, nil
}

// mldsa87P384Normalize returns a composite signature with its ECDSA half in the low-s form. RFC 10073 allows either,
// and its own test vector is high-s, so a signer outside nebula may well produce one.
func mldsa87P384Normalize(sig []byte) ([]byte, error) {
	if len(sig) <= mldsa.MLDSA87SignatureSize {
		return nil, fmt.Errorf("composite signature too short: %d bytes", len(sig))
	}
	ecSig, err := p384Normalize(sig[mldsa.MLDSA87SignatureSize:])
	if err != nil {
		return nil, err
	}
	return append(sig[:mldsa.MLDSA87SignatureSize:mldsa.MLDSA87SignatureSize], ecSig...), nil
}

// mldsa87P384SigningPublicKey derives a CA's composite public key from its private key.
func mldsa87P384SigningPublicKey(sk []byte) ([]byte, error) {
	if len(sk) != mldsa87P384SigningPrivateKeySize {
		return nil, ErrInvalidPrivateKey
	}
	mldsaSK, err := mldsa.NewPrivateKey(mldsa.MLDSA87(), sk[:mldsa.PrivateKeySize])
	if err != nil {
		return nil, err
	}
	ecSK, err := ecdsa.ParseRawPrivateKey(elliptic.P384(), sk[mldsa.PrivateKeySize:])
	if err != nil {
		return nil, err
	}
	point, err := ecSK.PublicKey.Bytes()
	if err != nil {
		return nil, err
	}
	return append(mldsaSK.PublicKey().Bytes(), point...), nil
}

// p384MLKEM1024PublicKey derives a host's public key from its private key.
func p384MLKEM1024PublicKey(sk []byte) ([]byte, error) {
	if len(sk) != p384MLKEM1024PrivateKeySize {
		return nil, ErrInvalidPrivateKey
	}
	ecSK, err := ecdh.P384().NewPrivateKey(sk[:p384ScalarSize])
	if err != nil {
		return nil, err
	}
	dk, err := mlkem.NewDecapsulationKey1024(sk[p384ScalarSize:])
	if err != nil {
		return nil, err
	}
	return append(ecSK.PublicKey().Bytes(), dk.EncapsulationKey().Bytes()...), nil
}

// p384MLKEM1024CheckPublicKey reports whether a host's or CA's public key is well formed.
func p384MLKEM1024CheckPublicKey(isCA bool, pk []byte) bool {
	if isCA {
		if len(pk) != mldsa87P384SigningPublicKeySize {
			return false
		}
		if _, err := mldsa.NewPublicKey(mldsa.MLDSA87(), pk[:mldsa.MLDSA87PublicKeySize]); err != nil {
			return false
		}
		_, err := ecdsa.ParseUncompressedPublicKey(elliptic.P384(), pk[mldsa.MLDSA87PublicKeySize:])
		return err == nil
	}
	if len(pk) != p384MLKEM1024PublicKeySize {
		return false
	}
	if _, err := ecdh.P384().NewPublicKey(pk[:p384PointSize]); err != nil {
		return false
	}
	_, err := mlkem.NewEncapsulationKey1024(pk[p384PointSize:])
	return err == nil
}

// p384MLKEM1024GenerateKeypair makes a host keypair.
func p384MLKEM1024GenerateKeypair() (pub, priv []byte, err error) {
	ecSK, err := ecdh.P384().GenerateKey(rand.Reader)
	if err != nil {
		return nil, nil, err
	}
	dk, err := mlkem.GenerateKey1024()
	if err != nil {
		return nil, nil, err
	}
	pub = append(ecSK.PublicKey().Bytes(), dk.EncapsulationKey().Bytes()...)
	priv = append(ecSK.Bytes(), dk.Bytes()...)
	return pub, priv, nil
}

// mldsa87P384GenerateSigningKeypair makes a CA keypair.
func mldsa87P384GenerateSigningKeypair() (pub, priv []byte, err error) {
	mldsaSK, err := mldsa.GenerateKey(mldsa.MLDSA87())
	if err != nil {
		return nil, nil, err
	}
	ecSK, err := ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
	if err != nil {
		return nil, nil, err
	}
	point, err := ecSK.PublicKey.Bytes()
	if err != nil {
		return nil, nil, err
	}
	scalar, err := ecSK.Bytes()
	if err != nil {
		return nil, nil, err
	}
	pub = append(mldsaSK.PublicKey().Bytes(), point...)
	priv = append(mldsaSK.Bytes(), scalar...)
	return pub, priv, nil
}

var p384HalfN = new(big.Int).Rsh(elliptic.P384().Params().N, 1)

// p384LowS reports whether an ASN.1 ECDSA P-384 signature is in its low-s form, s <= N/2.
func p384LowS(sig []byte) bool {
	_, s, err := parseECDSASignature(sig)
	return err == nil && s.Cmp(p384HalfN) <= 0
}

// p384Normalize returns an ASN.1 ECDSA P-384 signature in its low-s form.
func p384Normalize(sig []byte) ([]byte, error) {
	r, s, err := parseECDSASignature(sig)
	if err != nil {
		return nil, err
	}
	if s.Cmp(p384HalfN) <= 0 {
		return sig, nil
	}
	s.Sub(elliptic.P384().Params().N, s)
	var b cryptobyte.Builder
	b.AddASN1(asn1.SEQUENCE, func(b *cryptobyte.Builder) {
		b.AddASN1BigInt(r)
		b.AddASN1BigInt(s)
	})
	return b.Bytes()
}

func parseECDSASignature(sig []byte) (r, s *big.Int, err error) {
	r, s = new(big.Int), new(big.Int)
	var inner cryptobyte.String
	input := cryptobyte.String(sig)
	if !input.ReadASN1(&inner, asn1.SEQUENCE) || !input.Empty() || !inner.ReadASN1Integer(r) || !inner.ReadASN1Integer(s) || !inner.Empty() {
		return nil, nil, errors.New("invalid ASN.1")
	}
	return r, s, nil
}
