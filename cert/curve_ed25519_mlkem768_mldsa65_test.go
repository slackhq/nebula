//go:build !fips140v1.0

package cert

import (
	"crypto/mldsa"
	"encoding/json"
	"net/netip"
	"os"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// TestCompositeVector checks the composite signature against the id-MLDSA65-Ed25519-SHA512 vector of
// RFC 10073 Appendix E.
func TestCompositeVector(t *testing.T) {
	raw, err := os.ReadFile("testdata/composite_mldsa65_ed25519.json")
	require.NoError(t, err)
	var v struct{ M, Pk, Sk, S []byte }
	require.NoError(t, json.Unmarshal(raw, &v))

	pk, err := mldsa65Ed25519SigningPublicKey(v.Sk)
	require.NoError(t, err)
	assert.Equal(t, v.Pk, pk)
	assert.True(t, mldsa65Ed25519Verify(v.Pk, v.M, v.S))
	assert.False(t, mldsa65Ed25519Verify(v.Pk, append(v.M, 0), v.S))

	sign, err := mldsa65Ed25519Signer(v.Sk)
	require.NoError(t, err)
	sig, err := sign(v.M)
	require.NoError(t, err)
	assert.True(t, mldsa65Ed25519Verify(v.Pk, v.M, sig))
	// ML-DSA signs hedged, Ed25519 deterministically, so only the Ed25519 half matches the vector's.
	assert.Equal(t, v.S[mldsa.MLDSA65SignatureSize:], sig[mldsa.MLDSA65SignatureSize:])
}

func TestCompositeVerifyNeedsBoth(t *testing.T) {
	pk, sk, err := GenerateSigningKeypair(Curve_Ed25519_MLKEM768_MLDSA65)
	require.NoError(t, err)
	sign, err := mldsa65Ed25519Signer(sk)
	require.NoError(t, err)
	m := []byte("message")
	sig, err := sign(m)
	require.NoError(t, err)
	require.True(t, mldsa65Ed25519Verify(pk, m, sig))

	other, err := sign([]byte("other"))
	require.NoError(t, err)

	// Each half of another message's signature, spliced in, fails the whole.
	spliced := append(append([]byte{}, other[:mldsa.MLDSA65SignatureSize]...), sig[mldsa.MLDSA65SignatureSize:]...)
	assert.False(t, mldsa65Ed25519Verify(pk, m, spliced))
	spliced = append(append([]byte{}, sig[:mldsa.MLDSA65SignatureSize]...), other[mldsa.MLDSA65SignatureSize:]...)
	assert.False(t, mldsa65Ed25519Verify(pk, m, spliced))

	assert.False(t, mldsa65Ed25519Verify(pk, m, sig[:mldsa.MLDSA65SignatureSize]))
	assert.False(t, mldsa65Ed25519Verify(pk, m, append(append([]byte{}, sig...), 0)))
	assert.False(t, mldsa65Ed25519Verify(pk[:len(pk)-1], m, sig))

	// The Ed25519 half's s plus the group order is the same signature to a lax verifier; it must not be to ours, or the
	// certificate would have a second fingerprint.
	twin := append([]byte{}, sig...)
	s := twin[mldsa.MLDSA65SignatureSize+32:]
	carry := 0
	for i := range s {
		v := int(s[i]) + int(ed25519Order[i]) + carry
		s[i], carry = byte(v), v>>8
	}
	require.Zero(t, carry, "s + L fits in 32 bytes since s < L < 2^253")
	assert.False(t, mldsa65Ed25519Verify(pk, m, twin))
}

// ed25519Order is L, the order of the Ed25519 base point, little endian.
var ed25519Order = [32]byte{
	0xed, 0xd3, 0xf5, 0x5c, 0x1a, 0x63, 0x12, 0x58, 0xd6, 0x9c, 0xf7, 0xa2, 0xde, 0xf9, 0xde, 0x14,
	0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0x10,
}

func TestHybridCertificate(t *testing.T) {
	ca, _, caKey, caPEM := NewTestCaCert(Version2, Curve_Ed25519_MLKEM768_MLDSA65, time.Time{}, time.Time{}, nil, nil, []string{"g"})
	assert.Len(t, ca.PublicKey(), mldsa65Ed25519SigningPublicKeySize)
	assert.True(t, ca.CheckSignature(ca.PublicKey()))
	require.NoError(t, ca.VerifyPrivateKey(Curve_Ed25519_MLKEM768_MLDSA65, caKey))

	c, pub, keyPEM, crtPEM := NewTestCert(Version2, Curve_Ed25519_MLKEM768_MLDSA65, ca, caKey, "host", time.Time{}, time.Time{}, nil, nil, []string{"g"})
	assert.Len(t, pub, x25519MLKEM768PublicKeySize)
	key, _, curve, err := UnmarshalPrivateKeyFromPEM(keyPEM)
	require.NoError(t, err)
	assert.Equal(t, Curve_Ed25519_MLKEM768_MLDSA65, curve)
	require.NoError(t, c.VerifyPrivateKey(curve, key))
	_, other, err := GenerateKeypair(Curve_Ed25519_MLKEM768_MLDSA65)
	require.NoError(t, err)
	require.Error(t, c.VerifyPrivateKey(curve, other))

	fp, err := ca.Fingerprint()
	require.NoError(t, err)
	assert.Len(t, fp, 128, "SHA-512")
	assert.Equal(t, fp, c.Issuer())

	pool, err := NewCAPoolFromPEM(caPEM)
	require.NoError(t, err)
	parsed, _, err := UnmarshalCertificateFromPEM(crtPEM)
	require.NoError(t, err)
	_, err = pool.VerifyCertificate(time.Now(), parsed)
	require.NoError(t, err)

	pool.BlocklistFingerprint(mustFingerprint(t, parsed))
	_, err = pool.VerifyCertificate(time.Now(), parsed)
	require.ErrorIs(t, err, ErrBlockListed)

	// One pool holds CAs of both curves, and a CA signs only its own.
	p256CA, _, p256Key, _ := NewTestCaCert(Version2, Curve_P256, time.Time{}, time.Time{}, nil, nil, nil)
	require.NoError(t, pool.AddCA(p256CA))
	p256Host, _, _, _ := NewTestCert(Version2, Curve_P256, p256CA, p256Key, "p256", time.Time{}, time.Time{}, nil, nil, nil)
	_, err = pool.VerifyCertificate(time.Now(), p256Host)
	require.NoError(t, err)
	hostPub, _, err := GenerateKeypair(Curve_Ed25519_MLKEM768_MLDSA65)
	require.NoError(t, err)
	mixed := &TBSCertificate{
		Version:   Version2,
		Curve:     Curve_Ed25519_MLKEM768_MLDSA65,
		Name:      "mixed",
		Networks:  []netip.Prefix{netip.MustParsePrefix("10.0.0.2/8")},
		NotBefore: p256CA.NotBefore(),
		NotAfter:  p256CA.NotAfter(),
		PublicKey: hostPub,
	}
	_, err = mixed.Sign(p256CA, Curve_P256, p256Key)
	require.Error(t, err)
}

func mustFingerprint(t *testing.T, c Certificate) string {
	t.Helper()
	fp, err := c.Fingerprint()
	require.NoError(t, err)
	return fp
}

func TestHybridCertificateRefused(t *testing.T) {
	// The CNSA 2.0 hybrid is named in the enum but not supported yet.
	assert.False(t, Curve_P384_MLKEM1024_MLDSA87.Known())

	pub, priv, err := GenerateSigningKeypair(Curve_Ed25519_MLKEM768_MLDSA65)
	require.NoError(t, err)
	tbs := &TBSCertificate{
		Version:   Version1,
		Curve:     Curve_Ed25519_MLKEM768_MLDSA65,
		Name:      "v1",
		NotBefore: time.Now(),
		NotAfter:  time.Now().Add(time.Hour),
		PublicKey: pub,
		IsCA:      true,
	}
	_, err = tbs.Sign(nil, Curve_Ed25519_MLKEM768_MLDSA65, priv)
	require.Error(t, err, "the hybrid curve is v2 only")

	// A CA key in a host certificate, or a host key in a CA, is refused.
	tbs.Version = Version2
	hostPub, _, err := GenerateKeypair(Curve_Ed25519_MLKEM768_MLDSA65)
	require.NoError(t, err)
	tbs.PublicKey = hostPub
	_, err = tbs.Sign(nil, Curve_Ed25519_MLKEM768_MLDSA65, priv)
	require.ErrorIs(t, err, ErrInvalidPublicKey)

	ca, _, caKey, _ := NewTestCaCert(Version2, Curve_Ed25519_MLKEM768_MLDSA65, time.Time{}, time.Time{}, nil, nil, nil)
	host := &TBSCertificate{
		Version:   Version2,
		Curve:     Curve_Ed25519_MLKEM768_MLDSA65,
		Name:      "host",
		Networks:  []netip.Prefix{netip.MustParsePrefix("10.0.0.1/24")},
		NotBefore: ca.NotBefore(),
		NotAfter:  ca.NotAfter(),
		PublicKey: pub,
	}
	_, err = host.Sign(ca, Curve_Ed25519_MLKEM768_MLDSA65, caKey)
	require.ErrorIs(t, err, ErrInvalidPublicKey)
}

func TestHybridKeyPEM(t *testing.T) {
	pub, priv, err := GenerateKeypair(Curve_Ed25519_MLKEM768_MLDSA65)
	require.NoError(t, err)
	caPub, caPriv, err := GenerateSigningKeypair(Curve_Ed25519_MLKEM768_MLDSA65)
	require.NoError(t, err)

	b, _, curve, err := UnmarshalPublicKeyFromPEM(MarshalPublicKeyToPEM(Curve_Ed25519_MLKEM768_MLDSA65, pub))
	require.NoError(t, err)
	assert.Equal(t, Curve_Ed25519_MLKEM768_MLDSA65, curve)
	assert.Equal(t, pub, b)

	b, _, curve, err = UnmarshalPrivateKeyFromPEM(MarshalPrivateKeyToPEM(Curve_Ed25519_MLKEM768_MLDSA65, priv))
	require.NoError(t, err)
	assert.Equal(t, Curve_Ed25519_MLKEM768_MLDSA65, curve)
	assert.Equal(t, priv, b)

	b, _, curve, err = UnmarshalSigningPublicKeyFromPEM(MarshalSigningPublicKeyToPEM(Curve_Ed25519_MLKEM768_MLDSA65, caPub))
	require.NoError(t, err)
	assert.Equal(t, Curve_Ed25519_MLKEM768_MLDSA65, curve)
	assert.Equal(t, caPub, b)

	b, _, curve, err = UnmarshalSigningPrivateKeyFromPEM(MarshalSigningPrivateKeyToPEM(Curve_Ed25519_MLKEM768_MLDSA65, caPriv))
	require.NoError(t, err)
	assert.Equal(t, Curve_Ed25519_MLKEM768_MLDSA65, curve)
	assert.Equal(t, caPriv, b)

	// A host key is not a CA key, by banner or by size.
	_, _, _, err = UnmarshalSigningPrivateKeyFromPEM(MarshalPrivateKeyToPEM(Curve_Ed25519_MLKEM768_MLDSA65, priv))
	require.Error(t, err)
	_, _, _, err = UnmarshalPublicKeyFromPEM(MarshalPublicKeyToPEM(Curve_Ed25519_MLKEM768_MLDSA65, caPub))
	require.Error(t, err)

	kdf := NewArgon2Parameters(64*1024, 4, 3)
	enc, err := EncryptAndMarshalSigningPrivateKey(Curve_Ed25519_MLKEM768_MLDSA65, caPriv, []byte("pass"), kdf)
	require.NoError(t, err)
	_, _, curve, err = UnmarshalSigningPrivateKeyFromPEM(enc)
	require.ErrorIs(t, err, ErrPrivateKeyEncrypted)
	assert.Equal(t, Curve_Ed25519_MLKEM768_MLDSA65, curve)
	curve, b, _, err = DecryptAndUnmarshalSigningPrivateKey([]byte("pass"), enc)
	require.NoError(t, err)
	assert.Equal(t, Curve_Ed25519_MLKEM768_MLDSA65, curve)
	assert.Equal(t, caPriv, b)
}

func TestHybridMarshalJSON(t *testing.T) {
	ca, _, _, _ := NewTestCaCert(Version2, Curve_Ed25519_MLKEM768_MLDSA65, time.Time{}, time.Time{}, nil, nil, nil)
	b, err := ca.MarshalJSON()
	require.NoError(t, err)
	var j struct{ Curve string }
	require.NoError(t, json.Unmarshal(b, &j))
	assert.Equal(t, Curve_Ed25519_MLKEM768_MLDSA65.String(), j.Curve)
}

// TestBannersExported checks the curve uses the exported banners, which pem.go defines so fips140v1.0 builds that
// cannot build this curve still have them.
func TestBannersExported(t *testing.T) {
	ci := curves[Curve_Ed25519_MLKEM768_MLDSA65]
	assert.Equal(t, X25519MLKEM768PublicKeyBanner, ci.publicKeyBanner)
	assert.Equal(t, X25519MLKEM768PrivateKeyBanner, ci.privateKeyBanner)
	assert.Equal(t, MLDSA65Ed25519PublicKeyBanner, ci.signingPublicKeyBanner)
	assert.Equal(t, MLDSA65Ed25519PrivateKeyBanner, ci.signingPrivateKeyBanner)
	assert.Equal(t, EncryptedMLDSA65Ed25519PrivateKeyBanner, ci.encryptedSigningPrivateKeyBanner)
}
