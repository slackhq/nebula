package cert

import (
	"encoding/hex"
	"encoding/json"
	"maps"
	"net/netip"
	"slices"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// forEachPQCurve runs f for every post-quantum curve this build has, hybrid or not, as a subtest named after it. They
// are the curves version 1 certificates can not use.
func forEachPQCurve(t *testing.T, f func(t *testing.T, hc Curve)) {
	for _, c := range slices.Sorted(maps.Keys(curves)) {
		if !c.SupportsVersion(Version1) {
			t.Run(c.String(), func(t *testing.T) { f(t, c) })
		}
	}
}

func TestHybridCertificate(t *testing.T) {
	forEachPQCurve(t, func(t *testing.T, hc Curve) {
		ca, _, caKey, caPEM := NewTestCaCert(Version2, hc, time.Time{}, time.Time{}, nil, nil, []string{"g"})
		assert.Len(t, ca.PublicKey(), curves[hc].signingPublicKeySize)
		assert.True(t, ca.CheckSignature(ca.PublicKey()))
		require.NoError(t, ca.VerifyPrivateKey(hc, caKey))

		c, pub, keyPEM, crtPEM := NewTestCert(Version2, hc, ca, caKey, "host", time.Time{}, time.Time{}, nil, nil, []string{"g"})
		assert.Len(t, pub, curves[hc].publicKeySize)
		key, _, curve, err := UnmarshalPrivateKeyFromPEM(keyPEM)
		require.NoError(t, err)
		assert.Equal(t, hc, curve)
		require.NoError(t, c.VerifyPrivateKey(curve, key))
		_, other, err := GenerateKeypair(hc)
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
		hostPub, _, err := GenerateKeypair(hc)
		require.NoError(t, err)
		mixed := &TBSCertificate{
			Version:   Version2,
			Curve:     hc,
			Name:      "mixed",
			Networks:  []netip.Prefix{netip.MustParsePrefix("10.0.0.2/8")},
			NotBefore: p256CA.NotBefore(),
			NotAfter:  p256CA.NotAfter(),
			PublicKey: hostPub,
		}
		_, err = mixed.Sign(p256CA, Curve_P256, p256Key)
		require.Error(t, err)
	})
}

func mustFingerprint(t *testing.T, c Certificate) string {
	t.Helper()
	fp, err := c.Fingerprint()
	require.NoError(t, err)
	return fp
}

func TestHybridCertificateRefused(t *testing.T) {
	forEachPQCurve(t, func(t *testing.T, hc Curve) {
		pub, priv, err := GenerateSigningKeypair(hc)
		require.NoError(t, err)
		tbs := &TBSCertificate{
			Version:   Version1,
			Curve:     hc,
			Name:      "v1",
			NotBefore: time.Now(),
			NotAfter:  time.Now().Add(time.Hour),
			PublicKey: pub,
			IsCA:      true,
		}
		_, err = tbs.Sign(nil, hc, priv)
		require.Error(t, err, "the curve is v2 only")

		// A CA key in a host certificate, or a host key in a CA, is refused.
		tbs.Version = Version2
		hostPub, _, err := GenerateKeypair(hc)
		require.NoError(t, err)
		tbs.PublicKey = hostPub
		_, err = tbs.Sign(nil, hc, priv)
		require.ErrorIs(t, err, ErrInvalidPublicKey)

		ca, _, caKey, _ := NewTestCaCert(Version2, hc, time.Time{}, time.Time{}, nil, nil, nil)
		host := &TBSCertificate{
			Version:   Version2,
			Curve:     hc,
			Name:      "host",
			Networks:  []netip.Prefix{netip.MustParsePrefix("10.0.0.1/24")},
			NotBefore: ca.NotBefore(),
			NotAfter:  ca.NotAfter(),
			PublicKey: pub,
		}
		_, err = host.Sign(ca, hc, caKey)
		require.ErrorIs(t, err, ErrInvalidPublicKey)
	})
}

func TestHybridKeyPEM(t *testing.T) {
	forEachPQCurve(t, func(t *testing.T, hc Curve) {
		pub, priv, err := GenerateKeypair(hc)
		require.NoError(t, err)
		caPub, caPriv, err := GenerateSigningKeypair(hc)
		require.NoError(t, err)

		b, _, curve, err := UnmarshalPublicKeyFromPEM(MarshalPublicKeyToPEM(hc, pub))
		require.NoError(t, err)
		assert.Equal(t, hc, curve)
		assert.Equal(t, pub, b)

		b, _, curve, err = UnmarshalPrivateKeyFromPEM(MarshalPrivateKeyToPEM(hc, priv))
		require.NoError(t, err)
		assert.Equal(t, hc, curve)
		assert.Equal(t, priv, b)

		b, _, curve, err = UnmarshalSigningPublicKeyFromPEM(MarshalSigningPublicKeyToPEM(hc, caPub))
		require.NoError(t, err)
		assert.Equal(t, hc, curve)
		assert.Equal(t, caPub, b)

		b, _, curve, err = UnmarshalSigningPrivateKeyFromPEM(MarshalSigningPrivateKeyToPEM(hc, caPriv))
		require.NoError(t, err)
		assert.Equal(t, hc, curve)
		assert.Equal(t, caPriv, b)

		// A host key is not a CA key, by banner or by size.
		_, _, _, err = UnmarshalSigningPrivateKeyFromPEM(MarshalPrivateKeyToPEM(hc, priv))
		require.Error(t, err)
		_, _, _, err = UnmarshalPublicKeyFromPEM(MarshalPublicKeyToPEM(hc, caPub))
		require.Error(t, err)

		kdf := NewArgon2Parameters(64*1024, 4, 3)
		enc, err := EncryptAndMarshalSigningPrivateKey(hc, caPriv, []byte("pass"), kdf)
		require.NoError(t, err)
		_, _, curve, err = UnmarshalSigningPrivateKeyFromPEM(enc)
		require.ErrorIs(t, err, ErrPrivateKeyEncrypted)
		assert.Equal(t, hc, curve)
		curve, b, _, err = DecryptAndUnmarshalSigningPrivateKey([]byte("pass"), enc)
		require.NoError(t, err)
		assert.Equal(t, hc, curve)
		assert.Equal(t, caPriv, b)
	})
}

func TestHybridMarshalJSON(t *testing.T) {
	forEachPQCurve(t, func(t *testing.T, hc Curve) {
		ca, _, _, _ := NewTestCaCert(Version2, hc, time.Time{}, time.Time{}, nil, nil, nil)
		b, err := ca.MarshalJSON()
		require.NoError(t, err)
		var j struct{ Curve string }
		require.NoError(t, json.Unmarshal(b, &j))
		assert.Equal(t, hc.String(), j.Curve)
	})
}

func TestCertificateV2FingerprintSignatureInclusion(t *testing.T) {
	expectedHash := func(c *certificateV2, includeSig bool) string {
		h := c.curve.Hash().New()
		h.Write(c.rawDetails)
		h.Write([]byte{byte(c.curve)})
		h.Write(c.publicKey)
		if includeSig {
			h.Write(c.signature)
		}
		return hex.EncodeToString(h.Sum(nil))
	}

	var sawExcluded, sawIncluded []Curve
	for _, curve := range slices.Sorted(maps.Keys(curves)) {
		ci := curves[curve]
		if ci.signatureInFingerprint {
			sawIncluded = append(sawIncluded, curve)
		} else {
			sawExcluded = append(sawExcluded, curve)
		}

		t.Run(curve.String(), func(t *testing.T) {
			ca, _, caKey, caPEM := NewTestCaCert(Version2, curve, time.Time{}, time.Time{}, nil, nil, nil)
			host, _, _, _ := NewTestCert(Version2, curve, ca, caKey, "host", time.Time{}, time.Time{}, nil, nil, nil)

			for _, tc := range []struct {
				name string
				crt  Certificate
			}{
				{"ca", ca},
				{"host", host},
			} {
				t.Run(tc.name, func(t *testing.T) {
					v2, ok := tc.crt.(*certificateV2)
					require.True(t, ok)

					fp, err := v2.Fingerprint()
					require.NoError(t, err)
					assert.Equal(t, expectedHash(v2, ci.signatureInFingerprint), fp)

					mutated := v2.Copy().(*certificateV2)
					mutated.signature[0] ^= 0xff
					mutatedFP, err := mutated.Fingerprint()
					require.NoError(t, err)

					if !ci.signatureInFingerprint {
						assert.Equal(t, fp, mutatedFP, "fingerprint must not depend on signature")
						altFP, err := CalculateAlternateFingerprint(v2)
						require.NoError(t, err)
						assert.Empty(t, altFP)
					} else {
						assert.NotEqual(t, fp, mutatedFP, "legacy fingerprint must depend on signature")
						assert.Equal(t, expectedHash(mutated, true), mutatedFP)
					}
				})
			}

			if !ci.signatureInFingerprint {
				caV2 := ca.(*certificateV2)
				expectedCAFP := expectedHash(caV2, false)
				assert.Equal(t, expectedCAFP, host.Issuer())

				pool, err := NewCAPoolFromPEM(caPEM)
				require.NoError(t, err)
				cc, err := pool.VerifyCertificate(time.Now(), host)
				require.NoError(t, err)
				assert.Equal(t, expectedHash(host.(*certificateV2), false), cc.Fingerprint)
				require.NoError(t, pool.VerifyCachedCertificate(time.Now(), cc))

				pool.BlocklistFingerprint(cc.Fingerprint)
				_, err = pool.VerifyCertificate(time.Now(), host)
				require.ErrorIs(t, err, ErrBlockListed)
				require.ErrorIs(t, pool.VerifyCachedCertificate(time.Now(), cc), ErrBlockListed)
			}
		})
	}

	// Only the curves that shipped with the signature in their fingerprint may keep it.
	assert.Equal(t, []Curve{Curve_CURVE25519, Curve_P256}, sawIncluded)
	assert.Equal(t, []Curve{Curve_Ed25519_MLKEM768_MLDSA65, Curve_P384_MLKEM1024_MLDSA87, Curve_MLKEM1024_MLDSA87}, sawExcluded)
}
