package handshake

import (
	"net/netip"
	"testing"
	"time"

	"github.com/flynn/noise"
	"github.com/slackhq/nebula/cert"
	ct "github.com/slackhq/nebula/cert_test"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestNewCredentialCipherSuite(t *testing.T) {
	ciphers := []struct {
		name string
		fn   noise.CipherFunc
	}{
		{"AESGCM", noise.CipherAESGCM},
		{"ChaChaPoly", noise.CipherChaChaPoly},
	}

	tests := []struct {
		curve    cert.Curve
		wantDH   string
		wantHash string
	}{
		{cert.Curve_CURVE25519, "25519", "SHA256"},
		{cert.Curve_P256, "P256", "SHA256"},
		{cert.Curve_Ed25519_MLKEM768_MLDSA65, "MLKEM768+25519", "SHA512"},
		{cert.Curve_P384_MLKEM1024_MLDSA87, "MLKEM1024+P384", "SHA512"},
		{cert.Curve_MLKEM1024_MLDSA87, "MLKEM1024", "SHA512"},
	}

	netPrefix := []netip.Prefix{netip.MustParsePrefix("10.0.0.1/24")}

	for _, tt := range tests {
		t.Run(tt.curve.String(), func(t *testing.T) {
			ca, _, caKey, _ := ct.NewTestCaCert(cert.Version2, tt.curve, time.Time{}, time.Time{}, nil, nil, nil)
			c, _, rawKey, _ := ct.NewTestCert(cert.Version2, tt.curve, ca, caKey, "host", ca.NotBefore(), ca.NotAfter(), netPrefix, nil, nil)
			priv, _, _, err := cert.UnmarshalPrivateKeyFromPEM(rawKey)
			require.NoError(t, err)

			for _, cipher := range ciphers {
				t.Run(cipher.name, func(t *testing.T) {
					cred, err := NewCredential(c, priv, cipher.fn)
					require.NoError(t, err)
					require.NotNil(t, cred)
					want := tt.wantDH + "_" + cipher.name + "_" + tt.wantHash
					assert.Equal(t, want, string(cred.cipherSuite.Name()))
				})
			}
		})
	}
}

func TestNewHardwareCredential(t *testing.T) {
	tests := []struct {
		curve    cert.Curve
		wantName string
		wantErr  string
	}{
		{
			curve:   cert.Curve_CURVE25519,
			wantErr: "curve CURVE25519 is not supported with PKCS#11 keys",
		},
		{
			curve:    cert.Curve_P256,
			wantName: "P256_AESGCM_SHA256",
		},
		{
			curve:   cert.Curve_Ed25519_MLKEM768_MLDSA65,
			wantErr: "curve Ed25519_MLKEM768_MLDSA65 is not supported with PKCS#11 keys",
		},
		{
			curve:   cert.Curve_P384_MLKEM1024_MLDSA87,
			wantErr: "curve P384_MLKEM1024_MLDSA87 is not supported with PKCS#11 keys",
		},
		{
			curve:   cert.Curve_MLKEM1024_MLDSA87,
			wantErr: "curve MLKEM1024_MLDSA87 is not supported with PKCS#11 keys",
		},
	}

	netPrefix := []netip.Prefix{netip.MustParsePrefix("10.0.0.1/24")}

	for _, tt := range tests {
		t.Run(tt.curve.String(), func(t *testing.T) {
			ca, _, caKey, _ := ct.NewTestCaCert(cert.Version2, tt.curve, time.Time{}, time.Time{}, nil, nil, nil)
			c, _, _, _ := ct.NewTestCert(cert.Version2, tt.curve, ca, caKey, "host", ca.NotBefore(), ca.NotAfter(), netPrefix, nil, nil)

			cred, err := NewHardwareCredential(c, []byte("pkcs11:token=test"), noise.CipherAESGCM)
			if tt.wantErr != "" {
				require.EqualError(t, err, tt.wantErr)
				assert.Nil(t, cred)
				return
			}
			require.NoError(t, err)
			require.NotNil(t, cred)
			assert.Equal(t, tt.wantName, string(cred.cipherSuite.Name()))
		})
	}
}
