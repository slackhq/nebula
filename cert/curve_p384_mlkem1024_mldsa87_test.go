//go:build !fips140v1.0

package cert

import (
	"crypto/mldsa"
	"crypto/x509"
	"encoding/json"
	"os"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// TestCompositeVectorMLDSA87P384 checks the composite signature against the id-MLDSA87-ECDSA-P384-SHA512 vector of
// RFC 10073 Appendix E.
func TestCompositeVectorMLDSA87P384(t *testing.T) {
	raw, err := os.ReadFile("testdata/composite_mldsa87_p384.json")
	require.NoError(t, err)
	var v struct{ M, Pk, Sk, S []byte }
	require.NoError(t, json.Unmarshal(raw, &v))

	// The vector's private key is the ML-DSA seed followed by an RFC 5915 ECPrivateKey, ours has the raw scalar.
	ecSK, err := x509.ParseECPrivateKey(v.Sk[mldsa.PrivateKeySize:])
	require.NoError(t, err)
	scalar, err := ecSK.Bytes()
	require.NoError(t, err)
	sk := append(v.Sk[:mldsa.PrivateKeySize:mldsa.PrivateKeySize], scalar...)

	pk, err := mldsa87P384SigningPublicKey(sk)
	require.NoError(t, err)
	assert.Equal(t, v.Pk, pk)

	// The vector's ECDSA signature is high-s, which the composite signature allows and we do not.
	assert.False(t, p384LowS(v.S[mldsa.MLDSA87SignatureSize:]))
	assert.False(t, mldsa87P384Verify(v.Pk, v.M, v.S))
	low, err := mldsa87P384Normalize(v.S)
	require.NoError(t, err)
	assert.True(t, mldsa87P384Verify(v.Pk, v.M, low))

	sign, err := mldsa87P384Signer(sk)
	require.NoError(t, err)
	sig, err := sign(v.M)
	require.NoError(t, err)
	sig, err = mldsa87P384Normalize(sig)
	require.NoError(t, err)
	assert.True(t, mldsa87P384Verify(v.Pk, v.M, sig))
	assert.False(t, mldsa87P384Verify(v.Pk, append(v.M, 0), sig))
}

func TestCompositeVerifyNeedsBothMLDSA87P384(t *testing.T) {
	pk, sk, err := GenerateSigningKeypair(Curve_P384_MLKEM1024_MLDSA87)
	require.NoError(t, err)
	sign, err := mldsa87P384Signer(sk)
	require.NoError(t, err)
	m := []byte("message")
	sig, err := sign(m)
	require.NoError(t, err)
	sig, err = mldsa87P384Normalize(sig)
	require.NoError(t, err)
	require.True(t, mldsa87P384Verify(pk, m, sig))

	other, err := sign([]byte("other"))
	require.NoError(t, err)
	other, err = mldsa87P384Normalize(other)
	require.NoError(t, err)

	// Each half of another message's signature, spliced in, fails the whole.
	n := mldsa.MLDSA87SignatureSize
	spliced := append(append([]byte{}, other[:n]...), sig[n:]...)
	assert.False(t, mldsa87P384Verify(pk, m, spliced))
	spliced = append(append([]byte{}, sig[:n]...), other[n:]...)
	assert.False(t, mldsa87P384Verify(pk, m, spliced))

	assert.False(t, mldsa87P384Verify(pk, m, sig[:n]))
	assert.False(t, mldsa87P384Verify(pk, m, append(append([]byte{}, sig...), 0)))
	assert.False(t, mldsa87P384Verify(pk[:len(pk)-1], m, sig))
}

// Signing through the table brings the ECDSA half to low-s, whoever signs, so every certificate on the curve verifies.
func TestSignNormalizesMLDSA87P384(t *testing.T) {
	for range 8 {
		ca, _, _, _ := NewTestCaCert(Version2, Curve_P384_MLKEM1024_MLDSA87, testCertNow, testCertNow.Add(60e9), nil, nil, nil)
		assert.True(t, p384LowS(ca.Signature()[mldsa.MLDSA87SignatureSize:]))
		assert.True(t, ca.CheckSignature(ca.PublicKey()))
	}
}
