package nebula

import (
	"fmt"
	"net/netip"
	"testing"
	"time"

	"github.com/slackhq/nebula/cert"
	"github.com/slackhq/nebula/cert_test"
	"github.com/slackhq/nebula/config"
	"github.com/slackhq/nebula/test"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// The hybrid curve takes SHA-512 for its Noise hash, whatever the cipher, and FIPS 140-only mode refuses it for its
// X25519.
func TestNewCipherSuite_Hybrid(t *testing.T) {
	for _, cipher := range []string{"aesgcm", "chachapoly"} {
		cs, err := newCipherSuite(cert.Curve_Ed25519_MLKEM768_MLDSA65, false, cipher, false)
		require.NoError(t, err)
		want := map[string]string{"aesgcm": "25519_AESGCM_SHA512", "chachapoly": "25519_ChaChaPoly_SHA512"}[cipher]
		assert.Equal(t, want, string(cs.Name()))
	}

	cs, err := newCipherSuite(cert.Curve_Ed25519_MLKEM768_MLDSA65, false, "aesgcm", true)
	require.EqualError(t, err, "pki: use of Ed25519_MLKEM768_MLDSA65 is not allowed in FIPS 140-only mode")
	assert.Nil(t, cs)
}

// The CNSA 2.0 hybrid curve takes P-384 and SHA-512, and FIPS 140-only mode allows it: every algorithm is approved.
func TestNewCipherSuite_HybridP384(t *testing.T) {
	for _, enforced := range []bool{false, true} {
		cs, err := newCipherSuite(cert.Curve_P384_MLKEM1024_MLDSA87, false, "aesgcm", enforced)
		require.NoError(t, err)
		assert.Equal(t, "P384_AESGCM_SHA512", string(cs.Name()))
	}
	cs, err := newCipherSuite(cert.Curve_P384_MLKEM1024_MLDSA87, false, "chachapoly", false)
	require.NoError(t, err)
	assert.Equal(t, "P384_ChaChaPoly_SHA512", string(cs.Name()))
	_, err = newCipherSuite(cert.Curve_P384_MLKEM1024_MLDSA87, false, "chachapoly", true)
	require.EqualError(t, err, "pki: use of ChaChaPoly is not allowed in FIPS 140-only mode")
	_, err = newCipherSuite(cert.Curve_P384_MLKEM1024_MLDSA87, true, "aesgcm", false)
	require.EqualError(t, err, "pki: P384_MLKEM1024_MLDSA87 is not supported with PKCS#11 keys")
}

// The curve with ML-KEM-1024 alone has no DH function, so its suite is a KEM suite, with SHA-512. FIPS 140-only mode
// allows it: every algorithm is approved.
func TestNewCipherSuite_MLKEM1024(t *testing.T) {
	for _, enforced := range []bool{false, true} {
		cs, err := newCipherSuite(cert.Curve_MLKEM1024_MLDSA87, false, "aesgcm", enforced)
		require.NoError(t, err)
		assert.Equal(t, "MLKEM1024_AESGCM_SHA512", string(cs.Name()))
	}
	cs, err := newCipherSuite(cert.Curve_MLKEM1024_MLDSA87, false, "chachapoly", false)
	require.NoError(t, err)
	assert.Equal(t, "MLKEM1024_ChaChaPoly_SHA512", string(cs.Name()))
	_, err = newCipherSuite(cert.Curve_MLKEM1024_MLDSA87, false, "chachapoly", true)
	require.EqualError(t, err, "pki: use of ChaChaPoly is not allowed in FIPS 140-only mode")
	_, err = newCipherSuite(cert.Curve_MLKEM1024_MLDSA87, true, "aesgcm", false)
	require.EqualError(t, err, "pki: MLKEM1024_MLDSA87 is not supported with PKCS#11 keys")
}

// A node on a curve with a KEM holds one certificate on it, version 2, and its key, as a classical node holds its own.
func TestNewCertStateFromConfig_Hybrid(t *testing.T) {
	for _, curve := range []cert.Curve{
		cert.Curve_Ed25519_MLKEM768_MLDSA65,
		cert.Curve_P384_MLKEM1024_MLDSA87,
		cert.Curve_MLKEM1024_MLDSA87,
	} {
		t.Run(curve.String(), func(t *testing.T) {
			ca, _, caKey, _ := cert_test.NewTestCaCert(cert.Version2, curve, time.Time{}, time.Time{}, nil, nil, nil)
			host, _, keyPEM, certPEM := cert_test.NewTestCert(cert.Version2, curve, ca, caKey, "host", time.Time{}, time.Time{}, []netip.Prefix{netip.MustParsePrefix("10.1.0.1/16")}, nil, nil)
			load := func(certPEM, keyPEM []byte) (*CertState, error) {
				c := config.NewC(test.NewLogger())
				require.NoError(t, c.LoadString(fmt.Sprintf("pki:\n  cert: %q\n  key: %q\n", certPEM, keyPEM)))
				return newCertStateFromConfig(test.NewLogger(), c, "aes")
			}

			cs, err := load(certPEM, keyPEM)
			require.NoError(t, err)
			assert.Equal(t, host, cs.GetCredential(cert.Version2).Cert)
			assert.Equal(t, cert.Version2, cs.DefaultVersion())
			assert.Equal(t, []netip.Prefix{netip.MustParsePrefix("10.1.0.1/16")}, cs.myVpnNetworks)

			// The curves of a node's certificates never mix.
			classicalCA, _, classicalCAKey, _ := cert_test.NewTestCaCert(cert.Version1, cert.Curve_CURVE25519, time.Time{}, time.Time{}, nil, nil, nil)
			_, _, _, v1PEM := cert_test.NewTestCert(cert.Version1, cert.Curve_CURVE25519, classicalCA, classicalCAKey, "host", time.Time{}, time.Time{}, []netip.Prefix{netip.MustParsePrefix("10.1.0.1/16")}, nil, nil)
			_, err = load(append(append([]byte{}, v1PEM...), certPEM...), keyPEM)
			require.Error(t, err)

			// Nor does a key of another curve fit.
			_, _, otherKeyPEM, _ := cert_test.NewTestCert(cert.Version1, cert.Curve_CURVE25519, classicalCA, classicalCAKey, "other", time.Time{}, time.Time{}, []netip.Prefix{netip.MustParsePrefix("10.1.0.2/16")}, nil, nil)
			_, err = load(certPEM, otherKeyPEM)
			require.ErrorContains(t, err, "not a pair")
		})
	}
}
