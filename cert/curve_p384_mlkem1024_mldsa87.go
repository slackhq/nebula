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

// Curve_P384_MLKEM1024_MLDSA87 uses the existing v2 certificate fields, as Curve_Ed25519_MLKEM768_MLDSA65 does. Each
// key and signature is the concatenation of two values, post-quantum part first, with no length prefix or other
// framing. Every algorithm is in CNSA 1.0 or 2.0.
//
//	Value             Stored in             Layout                                         Bytes
//	Host public key   publicKey (host)      ML-KEM-1024 encapsulation key || P-384 x       1568 + 48 = 1616
//	CA public key     publicKey (CA)        ML-DSA-87 public key || P-384 point            2592 + 97 = 2689
//	Signature         signature             ML-DSA-87 signature || DER ECDSA signature     4627 + at most 104
//	Host private key  PEM file              ML-KEM-1024 seed || P-384 scalar                 64 + 48 =  112
//	CA private key    PEM file              ML-DSA-87 seed || P-384 scalar                   32 + 48 =   80
//
// The host keys are the layout of the hybrid KEM keys of github.com/flynn/noise, MLKEM1024 with its P384, so the
// handshake uses them as they are. Its P-384 public key is the compact representation of RFC 6090 (§4.2), the point's x
// coordinate alone; ECDH gives the same secret for either y. This is not the layout of SecP384r1MLKEM1024 in
// draft-ietf-tls-ecdhe-mlkem, which puts an uncompressed point first.
//
// The CA key and signature layouts are id-MLDSA87-ECDSA-P384-SHA512 from RFC 10073 (§4.1, §4.3), so the RFC's test
// vectors apply; the private key holds the P-384 scalar raw, as for P256, rather than as an RFC 5915 ECPrivateKey.
//
// To sign message M, both algorithms sign M' (RFC 10073 §3.2, see compositeMessage) with an empty ctx:
//
//	M' = "CompositeAlgorithmSignatures2025" || "COMPSIG-MLDSA87-ECDSA-P384-SHA512" || 0x00 || SHA-512(M)
//
// ML-DSA-87 signs M' with the label as its context, ECDSA P-384 signs SHA-384(M'). A signature is valid only if both
// parts verify and the ECDSA part is low-s. M is the same v2 signing input as on other curves.

func init() {
	curves[Curve_P384_MLKEM1024_MLDSA87] = &curveInfo{
		flags:  []string{"P384-MLKEM1024-MLDSA87"},
		hybrid: true,
		// Every algorithm is FIPS approved: P-384 ECDH and ECDSA, ML-KEM-1024, ML-DSA-87 and SHA-512.
		fipsApproved: true,
		// SHA-512 throughout, as CNSA 2.0 asks: a fingerprint's collision resistance is then 256 bits (NIST SP 800-57
		// Part 1 Rev. 5, Table 3), as for the curve's category 5 algorithms.
		hash: crypto.SHA512,

		publicKeyBanner:                  MLKEM1024P384PublicKeyBanner,
		privateKeyBanner:                 MLKEM1024P384PrivateKeyBanner,
		signingPublicKeyBanner:           MLDSA87ECDSAP384PublicKeyBanner,
		signingPrivateKeyBanner:          MLDSA87ECDSAP384PrivateKeyBanner,
		encryptedSigningPrivateKeyBanner: EncryptedMLDSA87ECDSAP384PrivateKeyBanner,

		publicKeySize:         mlkem1024P384PublicKeySize,
		privateKeySize:        mlkem1024P384PrivateKeySize,
		signingPublicKeySize:  mldsa87P384SigningPublicKeySize,
		signingPrivateKeySize: mldsa87P384SigningPrivateKeySize,
		signingKeyName:        "ML-DSA-87 ECDSA P384",

		verify:                 mldsa87P384Verify,
		signer:                 mldsa87P384Signer,
		normalize:              mldsa87P384Normalize,
		signingPublicKey:       mldsa87P384SigningPublicKey,
		publicKey:              mlkem1024P384PublicKey,
		checkPublicKey:         mlkem1024P384CheckPublicKey,
		generateKeypair:        mlkem1024P384GenerateKeypair,
		generateSigningKeypair: mldsa87P384GenerateSigningKeypair,
	}
}

// Sizes of the values described above.
const (
	p384PointSize  = 97 // uncompressed
	p384ScalarSize = 48
	// p384CompactSize is a P-384 public key in the compact representation, its x coordinate.
	p384CompactSize = 48

	// mlkem1024P384PublicKeySize is a host's public key: the ML-KEM-1024 encapsulation key followed by the x coordinate
	// of the P-384 key.
	mlkem1024P384PublicKeySize = mlkem.EncapsulationKeySize1024 + p384CompactSize
	// mlkem1024P384PrivateKeySize is a host's private key: the ML-KEM-1024 seed followed by the P-384 scalar.
	mlkem1024P384PrivateKeySize = mlkem.SeedSize + p384ScalarSize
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

// mlkem1024P384PublicKey derives a host's public key from its private key.
func mlkem1024P384PublicKey(sk []byte) ([]byte, error) {
	if len(sk) != mlkem1024P384PrivateKeySize {
		return nil, ErrInvalidPrivateKey
	}
	dk, err := mlkem.NewDecapsulationKey1024(sk[:mlkem.SeedSize])
	if err != nil {
		return nil, err
	}
	ecSK, err := ecdh.P384().NewPrivateKey(sk[mlkem.SeedSize:])
	if err != nil {
		return nil, err
	}
	return append(dk.EncapsulationKey().Bytes(), p384Compact(ecSK.PublicKey())...), nil
}

// mlkem1024P384CheckPublicKey reports whether a host's or CA's public key is well formed.
func mlkem1024P384CheckPublicKey(isCA bool, pk []byte) bool {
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
	if len(pk) != mlkem1024P384PublicKeySize {
		return false
	}
	if _, err := mlkem.NewEncapsulationKey1024(pk[:mlkem.EncapsulationKeySize1024]); err != nil {
		return false
	}
	return p384CompactOnCurve(pk[mlkem.EncapsulationKeySize1024:])
}

// mlkem1024P384GenerateKeypair makes a host keypair.
func mlkem1024P384GenerateKeypair() (pub, priv []byte, err error) {
	dk, err := mlkem.GenerateKey1024()
	if err != nil {
		return nil, nil, err
	}
	ecSK, err := ecdh.P384().GenerateKey(rand.Reader)
	if err != nil {
		return nil, nil, err
	}
	pub = append(dk.EncapsulationKey().Bytes(), p384Compact(ecSK.PublicKey())...)
	priv = append(dk.Bytes(), ecSK.Bytes()...)
	return pub, priv, nil
}

// p384Compact returns the compact representation of a P-384 public key, the x coordinate of its uncompressed point
// 0x04 || x || y.
func p384Compact(pk *ecdh.PublicKey) []byte {
	return pk.Bytes()[1 : 1+p384CompactSize : 1+p384CompactSize]
}

// p384CompactOnCurve reports whether x is the x coordinate of a point on P-384, which it is when the compressed point
// with that x and an even y decodes.
func p384CompactOnCurve(x []byte) bool {
	if len(x) != p384CompactSize {
		return false
	}
	px, _ := elliptic.UnmarshalCompressed(elliptic.P384(), append([]byte{0x02}, x...))
	return px != nil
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
