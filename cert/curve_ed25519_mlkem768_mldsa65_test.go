package cert

import (
	"crypto/mldsa"
	"encoding/json"
	"os"
	"testing"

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

// TestBannersExported checks the curve uses the exported banners defined in pem.go.
func TestBannersExported(t *testing.T) {
	ci := curves[Curve_Ed25519_MLKEM768_MLDSA65]
	assert.Equal(t, X25519MLKEM768PublicKeyBanner, ci.publicKeyBanner)
	assert.Equal(t, X25519MLKEM768PrivateKeyBanner, ci.privateKeyBanner)
	assert.Equal(t, MLDSA65Ed25519PublicKeyBanner, ci.signingPublicKeyBanner)
	assert.Equal(t, MLDSA65Ed25519PrivateKeyBanner, ci.signingPrivateKeyBanner)
	assert.Equal(t, EncryptedMLDSA65Ed25519PrivateKeyBanner, ci.encryptedSigningPrivateKeyBanner)
}
