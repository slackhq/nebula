package cert

import (
	"crypto/mldsa"
	"crypto/mlkem"
	"crypto/rand"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// A CA's signature is plain ML-DSA-87 over the message with an empty context, so any FIPS 204 signer makes one and any
// verifier checks one.
func TestMLDSA87Signature(t *testing.T) {
	pk, sk, err := GenerateSigningKeypair(Curve_MLKEM1024_MLDSA87)
	require.NoError(t, err)
	assert.Len(t, pk, mldsa.MLDSA87PublicKeySize)
	assert.Len(t, sk, mldsa.PrivateKeySize)
	derived, err := mldsa87SigningPublicKey(sk)
	require.NoError(t, err)
	assert.Equal(t, pk, derived)

	sign, err := mldsa87Signer(sk)
	require.NoError(t, err)
	m := []byte("message")
	sig, err := sign(m)
	require.NoError(t, err)
	assert.Len(t, sig, mldsa.MLDSA87SignatureSize)
	assert.True(t, mldsa87Verify(pk, m, sig))

	// crypto/mldsa itself agrees, both ways.
	mldsaSK, err := mldsa.NewPrivateKey(mldsa.MLDSA87(), sk)
	require.NoError(t, err)
	require.NoError(t, mldsa.Verify(mldsaSK.PublicKey(), m, sig, nil))
	theirs, err := mldsaSK.Sign(rand.Reader, m, nil)
	require.NoError(t, err)
	assert.True(t, mldsa87Verify(pk, m, theirs))

	// A signature under any other context is not ours.
	other, err := mldsaSK.Sign(rand.Reader, m, &mldsa.Options{Context: "nebula"})
	require.NoError(t, err)
	assert.False(t, mldsa87Verify(pk, m, other))

	assert.False(t, mldsa87Verify(pk, []byte("other"), sig))
	assert.False(t, mldsa87Verify(pk, m, sig[:len(sig)-1]))
	assert.False(t, mldsa87Verify(pk, m, append(append([]byte{}, sig...), 0)))
	assert.False(t, mldsa87Verify(pk[:len(pk)-1], m, sig))
	flipped := append([]byte{}, sig...)
	flipped[len(flipped)/2] ^= 1
	assert.False(t, mldsa87Verify(pk, m, flipped))

	otherPK, _, err := GenerateSigningKeypair(Curve_MLKEM1024_MLDSA87)
	require.NoError(t, err)
	assert.False(t, mldsa87Verify(otherPK, m, sig))

	_, err = mldsa87Signer(sk[:len(sk)-1])
	require.ErrorIs(t, err, ErrInvalidPrivateKey)
}

// A host key is an ML-KEM-1024 key and nothing else, and neither kind of key passes for the other.
func TestMLKEM1024HostKey(t *testing.T) {
	pub, priv, err := GenerateKeypair(Curve_MLKEM1024_MLDSA87)
	require.NoError(t, err)
	assert.Len(t, pub, mlkem.EncapsulationKeySize1024)
	assert.Len(t, priv, mlkem.SeedSize)
	derived, err := mlkem1024PublicKey(priv)
	require.NoError(t, err)
	assert.Equal(t, pub, derived)
	_, err = mlkem1024PublicKey(priv[:len(priv)-1])
	require.ErrorIs(t, err, ErrInvalidPrivateKey)

	caPub, _, err := GenerateSigningKeypair(Curve_MLKEM1024_MLDSA87)
	require.NoError(t, err)
	assert.True(t, mlkem1024CheckPublicKey(false, pub))
	assert.True(t, mlkem1024CheckPublicKey(true, caPub))
	assert.False(t, mlkem1024CheckPublicKey(true, pub))
	assert.False(t, mlkem1024CheckPublicKey(false, caPub))
	assert.False(t, mlkem1024CheckPublicKey(false, pub[:len(pub)-1]))
}

// The curve is post-quantum but not a hybrid.
func TestMLKEM1024MLDSA87NotHybrid(t *testing.T) {
	assert.True(t, Curve_MLKEM1024_MLDSA87.Known())
	assert.False(t, Curve_MLKEM1024_MLDSA87.Hybrid())
	assert.True(t, Curve_MLKEM1024_MLDSA87.KEM())
	assert.False(t, Curve_MLKEM1024_MLDSA87.SupportsVersion(Version1))
	assert.True(t, Curve_MLKEM1024_MLDSA87.FIPSApproved())
}

// TestBannersExportedMLKEM1024MLDSA87 checks the curve uses the exported banners defined in pem.go.
func TestBannersExportedMLKEM1024MLDSA87(t *testing.T) {
	ci := curves[Curve_MLKEM1024_MLDSA87]
	assert.Equal(t, MLKEM1024PublicKeyBanner, ci.publicKeyBanner)
	assert.Equal(t, MLKEM1024PrivateKeyBanner, ci.privateKeyBanner)
	assert.Equal(t, MLDSA87PublicKeyBanner, ci.signingPublicKeyBanner)
	assert.Equal(t, MLDSA87PrivateKeyBanner, ci.signingPrivateKeyBanner)
	assert.Equal(t, EncryptedMLDSA87PrivateKeyBanner, ci.encryptedSigningPrivateKeyBanner)
}
