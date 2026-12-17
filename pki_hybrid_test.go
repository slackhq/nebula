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

// FIPS 140-only mode refuses Ed25519_MLKEM768_MLDSA65 (for its X25519) and allows
// P384_MLKEM1024_MLDSA87 and MLKEM1024_MLDSA87 with AESGCM (refusing ChaChaPoly).
func TestCipherFunc_KEMCurves(t *testing.T) {
	for _, cipher := range []string{"aes", "chachapoly"} {
		cf, err := cipherFunc(cert.Curve_Ed25519_MLKEM768_MLDSA65, cipher, false)
		require.NoError(t, err)
		want := map[string]string{"aes": "AESGCM", "chachapoly": "ChaChaPoly"}[cipher]
		assert.Equal(t, want, cf.CipherName())
	}

	cf, err := cipherFunc(cert.Curve_Ed25519_MLKEM768_MLDSA65, "aes", true)
	require.EqualError(t, err, "pki: use of Ed25519_MLKEM768_MLDSA65 is not allowed in FIPS 140-only mode")
	assert.Nil(t, cf)

	for _, curve := range []cert.Curve{
		cert.Curve_P384_MLKEM1024_MLDSA87,
		cert.Curve_MLKEM1024_MLDSA87,
	} {
		for _, enforced := range []bool{false, true} {
			cf, err := cipherFunc(curve, "aes", enforced)
			require.NoError(t, err)
			assert.Equal(t, "AESGCM", cf.CipherName())
		}
		cf, err := cipherFunc(curve, "chachapoly", false)
		require.NoError(t, err)
		assert.Equal(t, "ChaChaPoly", cf.CipherName())

		_, err = cipherFunc(curve, "chachapoly", true)
		require.EqualError(t, err, "pki: use of ChaChaPoly is not allowed in FIPS 140-only mode")
	}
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
