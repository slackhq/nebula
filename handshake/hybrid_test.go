package handshake

import (
	"crypto/mlkem"
	"net/netip"
	"slices"
	"testing"
	"time"

	"github.com/flynn/noise"
	"github.com/slackhq/nebula/cert"
	ct "github.com/slackhq/nebula/cert_test"
	"github.com/slackhq/nebula/header"
	"github.com/slackhq/nebula/noiseutil"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// hybridCurve is the hybrid curve of the tests that run on one.
const hybridCurve = cert.Curve_Ed25519_MLKEM768_MLDSA65

// forEachKEMCurve runs f for every curve whose handshakes run a KEM pattern, hybrid or not, as a subtest named after
// it.
func forEachKEMCurve(t *testing.T, f func(t *testing.T, curve cert.Curve)) {
	for _, c := range []cert.Curve{
		cert.Curve_Ed25519_MLKEM768_MLDSA65,
		cert.Curve_P384_MLKEM1024_MLDSA87,
		cert.Curve_MLKEM1024_MLDSA87,
	} {
		t.Run(c.String(), func(t *testing.T) { f(t, c) })
	}
}

// hybridCipherSuite is the Noise suite of curve, as the pki builds it.
func hybridCipherSuite(t testing.TB, curve cert.Curve) noise.CipherSuite {
	t.Helper()
	cs, err := CurveCipherSuite(curve, false, noiseutil.CipherAESGCM)
	require.NoError(t, err)
	return cs
}

// newHybridCertState builds a peer holding a certificate on a curve with a KEM, the way the pki does.
func newHybridCertState(t *testing.T, curve cert.Curve, ca cert.Certificate, caKey []byte, name string, network string) (*testCertState, []byte) {
	t.Helper()
	c, _, rawPrivKey, _ := ct.NewTestCert(
		cert.Version2, curve, ca, caKey,
		name, ca.NotBefore(), ca.NotAfter(), []netip.Prefix{netip.MustParsePrefix(network)}, nil, nil,
	)
	priv, _, _, err := cert.UnmarshalPrivateKeyFromPEM(rawPrivKey)
	require.NoError(t, err)
	return hybridCertStateFor(t, c, priv), priv
}

func hybridCertStateFor(t *testing.T, c cert.Certificate, priv []byte) *testCertState {
	t.Helper()
	hs, err := c.MarshalForHandshakes()
	require.NoError(t, err)
	cred, err := NewCredential(c, hs, priv, hybridCipherSuite(t, c.Curve()))
	require.NoError(t, err)
	return &testCertState{
		version: cert.Version2,
		creds:   map[cert.Version]*Credential{cert.Version2: cred},
	}
}

func newHybridMachine(t *testing.T, cs *testCertState, verifier CertVerifier, initiator bool, localIndex uint32) *Machine {
	t.Helper()
	m, err := NewMachine(
		cert.Version2, cs.getCredential,
		verifier, func() (uint32, error) { return localIndex, nil },
		initiator, header.HandshakeIX1MLKEM,
	)
	require.NoError(t, err)
	return m
}

type hybridPeers struct {
	curve              cert.Curve
	pool               *cert.CAPool
	ca                 cert.Certificate
	initCS, respCS     *testCertState
	initPriv, respPriv []byte
}

func newHybridPeers(t *testing.T, curve cert.Curve) hybridPeers {
	t.Helper()
	ca, _, caKey, _ := ct.NewTestCaCert(cert.Version2, curve, time.Now().Add(-time.Hour), time.Now().Add(time.Hour), nil, nil, nil)
	pool := cert.NewCAPool()
	require.NoError(t, pool.AddCA(ca))
	initCS, initPriv := newHybridCertState(t, curve, ca, caKey, "initiator", "10.0.0.1/24")
	respCS, respPriv := newHybridCertState(t, curve, ca, caKey, "responder", "10.0.0.2/24")
	return hybridPeers{curve: curve, pool: pool, ca: ca, initCS: initCS, respCS: respCS, initPriv: initPriv, respPriv: respPriv}
}

func TestHybridIX(t *testing.T) {
	forEachKEMCurve(t, func(t *testing.T, curve cert.Curve) {
		p := newHybridPeers(t, curve)
		v := testVerifier(p.pool)
		initM := newHybridMachine(t, p.initCS, v, true, 1000)
		respM := newHybridMachine(t, p.respCS, v, false, 2000)

		msg1, err := initM.Initiate(nil)
		require.NoError(t, err)

		// The responder answers msg1 but can not complete until msg3.
		msg2, respResult, err := respM.ProcessPacket(nil, msg1)
		require.NoError(t, err)
		require.Nil(t, respResult)
		require.NotEmpty(t, msg2)

		// The initiator answers msg2 with msg3 and waits for msg4 before deriving transport keys.
		msg3, initResult, err := initM.ProcessPacket(nil, msg2)
		require.NoError(t, err)
		require.Nil(t, initResult)
		require.NotEmpty(t, msg3)

		// The responder completes on msg3 and produces the empty authenticated msg4.
		msg4, respResult, err := respM.ProcessPacket(nil, msg3)
		require.NoError(t, err)
		require.NotEmpty(t, msg4)
		require.NotNil(t, respResult)

		// The initiator completes when msg4 decrypts, proving responder possession of its static KEM key.
		out, initResult, err := initM.ProcessPacket(nil, msg4)
		require.NoError(t, err)
		require.Nil(t, out)
		require.NotNil(t, initResult)

		for i, msg := range [][]byte{msg1, msg2, msg3, msg4} {
			h := &header.H{}
			require.NoError(t, h.Parse(msg))
			assert.Equal(t, header.HandshakeIX1MLKEM, h.Subtype)
			assert.Equal(t, uint64(i+1), h.MessageCounter)
		}

		assert.Equal(t, uint32(2000), initResult.RemoteIndex)
		assert.Equal(t, uint32(1000), respResult.RemoteIndex)
		assert.Equal(t, curve, initResult.RemoteCert.Certificate.Curve())
		assert.Equal(t, curve, respResult.RemoteCert.Certificate.Curve())
		assert.Equal(t, "responder", initResult.RemoteCert.Certificate.Name())
		assert.Equal(t, "initiator", respResult.RemoteCert.Certificate.Name())
		assert.Equal(t, curve, initResult.MyCert.Curve())
		assert.Equal(t, uint64(4), initResult.MessageIndex)
		assert.Equal(t, uint64(4), respResult.MessageIndex)

		// The keys pair up in both directions.
		for _, pair := range [][2]*Result{{initResult, respResult}, {respResult, initResult}} {
			ct, err := pair[0].EKey.Encrypt(nil, nil, []byte("hello"))
			require.NoError(t, err)
			pt, err := pair[1].DKey.Decrypt(nil, nil, ct)
			require.NoError(t, err)
			assert.Equal(t, []byte("hello"), pt)
		}
	})
}

// A KEM handshake needs a certificate on a curve with a KEM, and such a certificate needs a KEM handshake.
func TestHybridIX_Curves(t *testing.T) {
	forEachKEMCurve(t, func(t *testing.T, curve cert.Curve) {
		p := newHybridPeers(t, curve)
		v := testVerifier(p.pool)

		_, err := NewMachine(cert.Version2, p.initCS.getCredential, v, func() (uint32, error) { return 1, nil }, true, header.HandshakeIXPSK0)
		require.ErrorIs(t, err, ErrCurveMismatch)

		ca, _, caKey, _ := ct.NewTestCaCert(cert.Version2, cert.Curve_CURVE25519, time.Now().Add(-time.Hour), time.Now().Add(time.Hour), nil, nil, nil)
		classical := newTestCertState(t, ca, caKey, "classical", []netip.Prefix{netip.MustParsePrefix("10.0.0.3/24")})
		_, err = NewMachine(cert.Version2, classical.getCredential, v, func() (uint32, error) { return 1, nil }, true, header.HandshakeIX1MLKEM)
		require.ErrorIs(t, err, ErrCurveMismatch)
	})
}

// A responder that does not trust the hybrid CA can not verify the initiator.
func TestHybridIX_UntrustedCA(t *testing.T) {
	forEachKEMCurve(t, func(t *testing.T, curve cert.Curve) {
		p := newHybridPeers(t, curve)
		other, _, _, _ := ct.NewTestCaCert(cert.Version2, curve, time.Now().Add(-time.Hour), time.Now().Add(time.Hour), nil, nil, nil)
		pool := cert.NewCAPool()
		require.NoError(t, pool.AddCA(other))

		initM := newHybridMachine(t, p.initCS, testVerifier(p.pool), true, 1000)
		respM := newHybridMachine(t, p.respCS, testVerifier(pool), false, 2000)
		msg1, err := initM.Initiate(nil)
		require.NoError(t, err)
		_, _, err = respM.ProcessPacket(nil, msg1)
		require.ErrorIs(t, err, cert.ErrCaNotFound)
	})
}

// A corrupted msg3 fails the responder (flynn/noise makes decryption errors terminal),
// while a corrupted msg4 is dropped without killing the initiator so the real msg4 still completes.
func TestHybridIX_CorruptMsg3(t *testing.T) {
	forEachKEMCurve(t, func(t *testing.T, curve cert.Curve) {
		p := newHybridPeers(t, curve)
		v := testVerifier(p.pool)
		initM := newHybridMachine(t, p.initCS, v, true, 1000)
		respM := newHybridMachine(t, p.respCS, v, false, 2000)

		msg1, err := initM.Initiate(nil)
		require.NoError(t, err)
		msg2, _, err := respM.ProcessPacket(nil, msg1)
		require.NoError(t, err)
		msg3, _, err := initM.ProcessPacket(nil, msg2)
		require.NoError(t, err)

		// A too-short msg3 is rejected without killing the responder.
		_, res, err := respM.ProcessPacket(nil, msg3[:header.Len+10])
		require.Error(t, err)
		require.Nil(t, res)
		require.False(t, respM.Failed())

		// The real msg3 completes and emits msg4.
		msg4, res, err := respM.ProcessPacket(nil, msg3)
		require.NoError(t, err)
		require.NotEmpty(t, msg4)
		require.NotNil(t, res)

		// A corrupted msg4 is dropped without killing the initiator, and the real one completes.
		bad4 := append([]byte(nil), msg4...)
		bad4[len(bad4)-1] ^= 1
		_, res, err = initM.ProcessPacket(nil, bad4)
		require.Error(t, err)
		require.Nil(t, res)
		require.False(t, initM.Failed())

		out, res, err := initM.ProcessPacket(nil, msg4)
		require.NoError(t, err)
		require.Nil(t, out)
		require.NotNil(t, res)
	})
}

// withKEMKey returns a peer holding c but some other ML-KEM key, who wants to be c's peer. On a hybrid curve it holds
// c's DH private key too: someone who broke the DH key, say with a quantum computer.
func withKEMKey(t *testing.T, c cert.Certificate, priv []byte) *testCertState {
	t.Helper()
	_, other, err := cert.GenerateKeypair(c.Curve())
	require.NoError(t, err)
	// The host private key is the ML-KEM seed, followed on a hybrid curve by the DH private key.
	forged := append(other[:mlkem.SeedSize:mlkem.SeedSize], priv[mlkem.SeedSize:]...)
	return hybridCertStateFor(t, c, forged)
}

// Without the ML-KEM key no one gets through as the initiator, whether or not they hold the DH private key. noise
// sends the static public key of the private key it holds, so a forged ML-KEM key changes the key in s and the
// certificate no longer verifies against it.
func TestHybridIX_ImpersonateInitiator(t *testing.T) {
	forEachKEMCurve(t, func(t *testing.T, curve cert.Curve) {
		p := newHybridPeers(t, curve)
		v := testVerifier(p.pool)
		attacker := withKEMKey(t, p.initCS.creds[cert.Version2].Cert, p.initPriv)

		initM := newHybridMachine(t, attacker, v, true, 1000)
		respM := newHybridMachine(t, p.respCS, v, false, 2000)
		msg1, err := initM.Initiate(nil)
		require.NoError(t, err)
		msg2, res, err := respM.ProcessPacket(nil, msg1)
		require.ErrorIs(t, err, cert.ErrSignatureMismatch)
		require.Nil(t, msg2)
		require.Nil(t, res)
		require.True(t, respM.Failed())
	})
}

// Nor does it get anyone through as the responder, for the same reason: the initiator refuses the certificate in
// msg2.
func TestHybridIX_ImpersonateResponder(t *testing.T) {
	forEachKEMCurve(t, func(t *testing.T, curve cert.Curve) {
		p := newHybridPeers(t, curve)
		v := testVerifier(p.pool)
		attacker := withKEMKey(t, p.respCS.creds[cert.Version2].Cert, p.respPriv)

		initM := newHybridMachine(t, p.initCS, v, true, 1000)
		respM := newHybridMachine(t, attacker, v, false, 2000)
		msg1, err := initM.Initiate(nil)
		require.NoError(t, err)
		msg2, _, err := respM.ProcessPacket(nil, msg1)
		require.NoError(t, err)

		msg3, res, err := initM.ProcessPacket(nil, msg2)
		require.ErrorIs(t, err, cert.ErrSignatureMismatch)
		require.Nil(t, msg3)
		require.Nil(t, res)
		require.True(t, initM.Failed())
	})
}

// Two curves with KEMs share the pattern but not its keys: a node on one never completes a handshake with a node on the
// other, even trusting its CA.
func TestHybridIX_CrossCurve(t *testing.T) {
	peers := []hybridPeers{
		newHybridPeers(t, cert.Curve_Ed25519_MLKEM768_MLDSA65),
		newHybridPeers(t, cert.Curve_P384_MLKEM1024_MLDSA87),
		newHybridPeers(t, cert.Curve_MLKEM1024_MLDSA87),
	}
	pool := cert.NewCAPool()
	for _, p := range peers {
		require.NoError(t, pool.AddCA(p.ca))
	}
	v := testVerifier(pool)

	for i, initP := range peers {
		for j, respP := range peers {
			if i == j {
				continue
			}
			initM := newHybridMachine(t, initP.initCS, v, true, 1000)
			respM := newHybridMachine(t, respP.respCS, v, false, 2000)
			msg1, err := initM.Initiate(nil)
			require.NoError(t, err)
			msg2, res, err := respM.ProcessPacket(nil, msg1)
			require.Error(t, err, "%s msg1 to a %s responder", initP.curve, respP.curve)
			assert.Nil(t, res)
			assert.Nil(t, msg2)
		}
	}
}

func TestBuildResponseNoiseOverheadExact(t *testing.T) {
	checkExact := func(t *testing.T, m *Machine, flags msgFlags, out []byte, payload Payload) {
		t.Helper()
		var payloadLen int
		if flags.expectsPayload || flags.expectsCert {
			payloadLen = len(MarshalPayload(nil, payload))
		}
		wantLen := header.Len + m.noiseOverhead(flags) + payloadLen
		assert.Len(t, out, wantLen)
		assert.Equal(t, cap(slices.Grow([]byte(nil), wantLen)), cap(out), "WriteMessage reallocated out buffer")
	}

	for _, curve := range []cert.Curve{
		cert.Curve_CURVE25519,
		cert.Curve_P256,
		cert.Curve_Ed25519_MLKEM768_MLDSA65,
		cert.Curve_P384_MLKEM1024_MLDSA87,
		cert.Curve_MLKEM1024_MLDSA87,
	} {
		t.Run(curve.String(), func(t *testing.T) {
			ca, _, caKey, _ := ct.NewTestCaCert(cert.Version2, curve, time.Now().Add(-time.Hour), time.Now().Add(time.Hour), nil, nil, nil)
			pool := cert.NewCAPool()
			require.NoError(t, pool.AddCA(ca))
			initCS, _ := newHybridCertState(t, curve, ca, caKey, "initiator", "10.0.0.1/24")
			respCS, _ := newHybridCertState(t, curve, ca, caKey, "responder", "10.0.0.2/24")
			v := testVerifier(pool)

			subtype := header.HandshakeIXPSK0
			if curveSuites[curve].withKEM() {
				subtype = header.HandshakeIX1MLKEM
			}

			initM, err := NewMachine(cert.Version2, initCS.getCredential, v, func() (uint32, error) { return 1000, nil }, true, subtype)
			require.NoError(t, err)
			respM, err := NewMachine(cert.Version2, respCS.getCredential, v, func() (uint32, error) { return 2000, nil }, false, subtype)
			require.NoError(t, err)

			f1 := initM.msgs[0]
			msg1, err := initM.Initiate(nil)
			require.NoError(t, err)
			checkExact(t, initM, f1, msg1, Payload{
				InitiatorIndex: 1000,
				Time:           uint64(time.Now().UnixNano()),
				Cert:           initCS.getCredential(cert.Version2).Bytes,
				CertVersion:    uint32(cert.Version2),
			})

			f2 := respM.msgs[1]
			msg2, _, err := respM.ProcessPacket(nil, msg1)
			require.NoError(t, err)
			checkExact(t, respM, f2, msg2, Payload{
				InitiatorIndex: 1000,
				ResponderIndex: 2000,
				Time:           uint64(time.Now().UnixNano()),
				Cert:           respCS.getCredential(cert.Version2).Bytes,
				CertVersion:    uint32(cert.Version2),
			})

			if subtype == header.HandshakeIX1MLKEM {
				f3 := initM.msgs[2]
				msg3, _, err := initM.ProcessPacket(nil, msg2)
				require.NoError(t, err)
				checkExact(t, initM, f3, msg3, Payload{})
			}
		})
	}
}
