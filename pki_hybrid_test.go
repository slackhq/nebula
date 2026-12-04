//go:build !fips140v1.0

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

// The cert package has the hybrid curve but there is no handshake for it yet, so it has no cipher suite.
func TestNewCipherSuite_Hybrid(t *testing.T) {
	const want = "unsupported curve: Ed25519_MLKEM768_MLDSA65: this version of nebula supports its certificates but can not run a node on it"
	for _, cipher := range []string{"aesgcm", "chachapoly"} {
		for _, fips140Enforced := range []bool{false, true} {
			cs, err := newCipherSuite(cert.Curve_Ed25519_MLKEM768_MLDSA65, false, cipher, fips140Enforced)
			require.EqualError(t, err, want)
			assert.Nil(t, cs)
		}
	}
}

// A node can not run on the hybrid curve yet: a valid certificate and key on it are refused at startup, and on a
// reload, which leaves the node on the certificate it had. A hybrid CA beside a classical one is no trouble.
func TestPKI_HybridCertRefused(t *testing.T) {
	const want = "unsupported curve: Ed25519_MLKEM768_MLDSA65: this version of nebula supports its certificates but can not run a node on it"
	networks := []netip.Prefix{netip.MustParsePrefix("10.1.0.1/16")}

	ca, _, caKey, caPEM := cert_test.NewTestCaCert(cert.Version2, cert.Curve_Ed25519_MLKEM768_MLDSA65, time.Time{}, time.Time{}, nil, nil, nil)
	_, _, keyPEM, certPEM := cert_test.NewTestCert(cert.Version2, cert.Curve_Ed25519_MLKEM768_MLDSA65, ca, caKey, "host", time.Time{}, time.Time{}, networks, nil, nil)
	hybridConfig := fmt.Sprintf("pki:\n  ca: %q\n  cert: %q\n  key: %q\n", caPEM, certPEM, keyPEM)

	c := config.NewC(test.NewLogger())
	require.NoError(t, c.LoadString(hybridConfig))
	cs, err := newCertStateFromConfig(test.NewLogger(), c, "aes")
	require.EqualError(t, err, want)
	assert.Nil(t, cs)

	p, err := NewPKIFromConfig(test.NewLogger(), c)
	require.ErrorContains(t, err, want)
	assert.Nil(t, p)

	classicalCA, _, classicalCAKey, classicalCAPEM := cert_test.NewTestCaCert(cert.Version2, cert.Curve_CURVE25519, time.Time{}, time.Time{}, nil, nil, nil)
	classical, _, classicalKeyPEM, classicalPEM := cert_test.NewTestCert(cert.Version2, cert.Curve_CURVE25519, classicalCA, classicalCAKey, "host", time.Time{}, time.Time{}, networks, nil, nil)
	c = config.NewC(test.NewLogger())
	require.NoError(t, c.LoadString(fmt.Sprintf("pki:\n  ca: %q\n  cert: %q\n  key: %q\n", append(append([]byte{}, classicalCAPEM...), caPEM...), classicalPEM, classicalKeyPEM)))
	p, err = NewPKIFromConfig(test.NewLogger(), c)
	require.NoError(t, err)
	assert.Len(t, p.GetCAPool().CAs, 2)

	res := c.ReloadConfigString(hybridConfig)
	require.NoError(t, res.Err)
	assert.True(t, res.Failed)
	assert.False(t, res.RestartRequired)
	assert.Equal(t, classical, p.getCertState().GetDefaultCertificate())
}
