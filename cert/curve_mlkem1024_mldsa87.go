package cert

import (
	"crypto"
	"crypto/mldsa"
	"crypto/mlkem"
	"crypto/rand"
)

// Curve_MLKEM1024_MLDSA87 is post-quantum with no classical part: a host key is an ML-KEM-1024 key alone and a CA key
// an ML-DSA-87 key alone, the key establishment and signature algorithms of CNSA 2.0. It uses the existing v2
// certificate fields, each value as FIPS 203 and FIPS 204 encode it.
//
//	Value             Stored in             Layout                             Bytes
//	Host public key   publicKey (host)      ML-KEM-1024 encapsulation key      1568
//	CA public key     publicKey (CA)        ML-DSA-87 public key               2592
//	Signature         signature             ML-DSA-87 signature                4627
//	Host private key  PEM file              ML-KEM-1024 seed                     64
//	CA private key    PEM file              ML-DSA-87 seed                       32
//
// A CA signs message M, the same v2 signing input as on other curves, with ML-DSA-87 as FIPS 204 defines it
// (ML-DSA.Sign, hedged) and an empty context. There is no pre-hash and no composite: nothing here is a hybrid.
//
// The host keys are also the layout of the ML-KEM keys of github.com/flynn/noise, so the handshake uses them as they
// are.

func init() {
	curves[Curve_MLKEM1024_MLDSA87] = &curveInfo{
		flags: []string{"MLKEM1024-MLDSA87"},
		kem:   true,
		// Every algorithm is FIPS approved: ML-KEM-1024, ML-DSA-87 and SHA-512.
		fipsApproved: true,
		// SHA-512 throughout, as CNSA 2.0 asks: a fingerprint's collision resistance is then 256 bits (NIST SP 800-57
		// Part 1 Rev. 5, Table 3), as for the curve's category 5 algorithms.
		hash: crypto.SHA512,

		publicKeyBanner:                  MLKEM1024PublicKeyBanner,
		privateKeyBanner:                 MLKEM1024PrivateKeyBanner,
		signingPublicKeyBanner:           MLDSA87PublicKeyBanner,
		signingPrivateKeyBanner:          MLDSA87PrivateKeyBanner,
		encryptedSigningPrivateKeyBanner: EncryptedMLDSA87PrivateKeyBanner,

		publicKeySize:         mlkem.EncapsulationKeySize1024,
		privateKeySize:        mlkem.SeedSize,
		signingPublicKeySize:  mldsa.MLDSA87PublicKeySize,
		signingPrivateKeySize: mldsa.PrivateKeySize,
		signingKeyName:        "ML-DSA-87",

		verify:                 mldsa87Verify,
		signer:                 mldsa87Signer,
		signingPublicKey:       mldsa87SigningPublicKey,
		publicKey:              mlkem1024PublicKey,
		checkPublicKey:         mlkem1024CheckPublicKey,
		generateKeypair:        mlkem1024GenerateKeypair,
		generateSigningKeypair: mldsa87GenerateSigningKeypair,
	}
}

// mldsa87Verify checks an ML-DSA-87 signature of m by a CA's public key. FIPS 204 designs ML-DSA to be
// strongly unforgeable, so no signature has a twin that would give the certificate a second fingerprint.
func mldsa87Verify(pk, m, sig []byte) bool {
	if len(sig) != mldsa.MLDSA87SignatureSize {
		return false
	}
	mldsaPK, err := mldsa.NewPublicKey(mldsa.MLDSA87(), pk)
	if err != nil {
		return false
	}
	return mldsa.Verify(mldsaPK, m, sig, nil) == nil
}

// mldsa87Signer returns a SignerLambda that signs messages with a CA's private key, an ML-DSA-87 seed.
func mldsa87Signer(sk []byte) (SignerLambda, error) {
	mldsaSK, err := mldsa87PrivateKey(sk)
	if err != nil {
		return nil, err
	}
	return func(m []byte) ([]byte, error) {
		return mldsaSK.Sign(rand.Reader, m, nil)
	}, nil
}

func mldsa87PrivateKey(sk []byte) (*mldsa.PrivateKey, error) {
	if len(sk) != mldsa.PrivateKeySize {
		return nil, ErrInvalidPrivateKey
	}
	return mldsa.NewPrivateKey(mldsa.MLDSA87(), sk)
}

// mldsa87SigningPublicKey derives a CA's public key from its private key.
func mldsa87SigningPublicKey(sk []byte) ([]byte, error) {
	mldsaSK, err := mldsa87PrivateKey(sk)
	if err != nil {
		return nil, err
	}
	return mldsaSK.PublicKey().Bytes(), nil
}

// mlkem1024PublicKey derives a host's public key from its private key.
func mlkem1024PublicKey(sk []byte) ([]byte, error) {
	if len(sk) != mlkem.SeedSize {
		return nil, ErrInvalidPrivateKey
	}
	dk, err := mlkem.NewDecapsulationKey1024(sk)
	if err != nil {
		return nil, err
	}
	return dk.EncapsulationKey().Bytes(), nil
}

// mlkem1024CheckPublicKey reports whether a host's or CA's public key is well formed.
func mlkem1024CheckPublicKey(isCA bool, pk []byte) bool {
	if isCA {
		_, err := mldsa.NewPublicKey(mldsa.MLDSA87(), pk)
		return err == nil
	}
	_, err := mlkem.NewEncapsulationKey1024(pk)
	return err == nil
}

// mlkem1024GenerateKeypair makes a host keypair.
func mlkem1024GenerateKeypair() (pub, priv []byte, err error) {
	dk, err := mlkem.GenerateKey1024()
	if err != nil {
		return nil, nil, err
	}
	return dk.EncapsulationKey().Bytes(), dk.Bytes(), nil
}

// mldsa87GenerateSigningKeypair makes a CA keypair.
func mldsa87GenerateSigningKeypair() (pub, priv []byte, err error) {
	mldsaSK, err := mldsa.GenerateKey(mldsa.MLDSA87())
	if err != nil {
		return nil, nil, err
	}
	return mldsaSK.PublicKey().Bytes(), mldsaSK.Bytes(), nil
}
