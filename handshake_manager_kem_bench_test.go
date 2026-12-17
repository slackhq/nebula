package nebula

import (
	"log/slog"
	"net/netip"
	"testing"
	"time"

	"github.com/slackhq/nebula/cert"
	"github.com/slackhq/nebula/cert_test"
	"github.com/slackhq/nebula/config"
	"github.com/slackhq/nebula/handshake"
	"github.com/slackhq/nebula/handshake/fragment"
	"github.com/slackhq/nebula/header"
	"github.com/slackhq/nebula/udp"
	"github.com/stretchr/testify/require"
)

func newBenchHybridManager(b *testing.B, ca cert.Certificate, cs *CertState, blocklist ...string) *HandshakeManager {
	b.Helper()
	l := slog.New(slog.DiscardHandler)
	cfg := defaultHandshakeConfig
	cfg.repairDelay = 0
	cfg.messageMetrics = newMessageMetricsOnlyRecvError()

	lh := newTestLighthouse()
	lh.remoteAllowList.Store(&RemoteAllowList{})
	hostMap := newHostMap(l)
	hostMap.preferredRanges.Store(&[]netip.Prefix{})

	hm := NewHandshakeManager(l, hostMap, lh, udp.NoopConn{}, cfg)
	b.Cleanup(hm.kem.stop)

	pool := cert.NewCAPool()
	require.NoError(b, pool.AddCA(ca))
	for _, fp := range blocklist {
		pool.BlocklistFingerprint(fp)
	}

	conf := config.NewC(l)
	cm, err := newConnectionManagerFromConfig(l, conf, hostMap, NewPunchyFromConfig(l, conf, nil))
	require.NoError(b, err)

	f := &Interface{
		pki:                &PKI{},
		outside:            udp.NoopConn{},
		l:                  l,
		lightHouse:         lh,
		hostMap:            hostMap,
		myVpnAddrsTable:    cs.myVpnAddrsTable,
		myVpnNetworksTable: cs.myVpnNetworksTable,
		connectionManager:  cm,
		relayManager:       NewRelayManager(b.Context(), l, hostMap, conf),
		writers:            []udp.Conn{udp.NoopConn{}},
	}
	f.pki.cs.Store(cs)
	f.pki.caPool.Store(pool)
	f.connectionManager.intf = f
	hm.f = f
	return hm
}

func makeBenchCertState(b *testing.B, curve cert.Curve, ca cert.Certificate, caKey []byte, name, cidr string) (*CertState, cert.Certificate) {
	b.Helper()
	c, _, keyPEM, _ := cert_test.NewTestCert(cert.Version2, curve, ca, caKey, name, ca.NotBefore(), ca.NotAfter(), []netip.Prefix{netip.MustParsePrefix(cidr)}, nil, nil)
	key, _, parsedCurve, err := cert.UnmarshalPrivateKeyFromPEM(keyPEM)
	require.NoError(b, err)
	cs, err := newCertState(cert.Version2, nil, c, false, parsedCurve, key, "aes")
	require.NoError(b, err)
	return cs, c
}

func makeBenchMsg1(b *testing.B, ca cert.Certificate, cs *CertState, index uint32) []byte {
	b.Helper()
	pool := cert.NewCAPool()
	require.NoError(b, pool.AddCA(ca))
	m, err := handshake.NewMachine(cert.Version2, cs.GetCredential,
		func(c cert.Certificate) (*cert.CachedCertificate, error) {
			return pool.VerifyCertificate(time.Now(), c)
		},
		func() (uint32, error) { return index, nil }, true, header.HandshakeIX1MLKEM)
	require.NoError(b, err)
	msg1, err := m.Initiate(nil)
	require.NoError(b, err)
	return msg1
}

func fragmentBenchMsg1(b *testing.B, msg1 []byte, fragID uint32) ([][]byte, []header.H) {
	b.Helper()
	s, err := fragment.NewSender(msg1, fragID)
	require.NoError(b, err)
	pkts, _, err := s.Attempt(0)
	require.NoError(b, err)
	hdrs := make([]header.H, len(pkts))
	for i, p := range pkts {
		require.NoError(b, hdrs[i].Parse(p))
	}
	return pkts, hdrs
}

// BenchmarkKEMMsg1Reject measures per-msg1 responder CPU and allocation cost across
// rejection paths (stateless cookie under load, malformed/forged/blocklisted certs,
// per-peer cap, and global cap) for every post-quantum curve.
func BenchmarkKEMMsg1Reject(b *testing.B) {
	curves := []struct {
		name  string
		curve cert.Curve
	}{
		{"Ed25519_MLKEM768_MLDSA65", cert.Curve_Ed25519_MLKEM768_MLDSA65},
		{"P384_MLKEM1024_MLDSA87", cert.Curve_P384_MLKEM1024_MLDSA87},
		{"MLKEM1024_MLDSA87", cert.Curve_MLKEM1024_MLDSA87},
	}

	for _, tc := range curves {
		b.Run(tc.name, func(b *testing.B) {
			now := time.Now()
			ca, _, caKey, _ := cert_test.NewTestCaCert(cert.Version2, tc.curve, now.Add(-time.Minute), now.Add(time.Hour), nil, nil, nil)
			respCS, _ := makeBenchCertState(b, tc.curve, ca, caKey, "responder", "10.0.0.1/24")
			initCS, initCert := makeBenchCertState(b, tc.curve, ca, caKey, "initiator", "10.0.0.2/24")

			// Valid msg1 from initiator (index 9001).
			validMsg1 := makeBenchMsg1(b, ca, initCS, 9001)
			validPkts, validHdrs := fragmentBenchMsg1(b, validMsg1, 9001)

			// Forged-signature msg1: flip the last byte of the handshake cert bytes (inside the
			// CA signature) so it parses cleanly, matches our CA issuer, and triggers full CA sig verify.
			forgedCS := *initCS
			forgedCred := *initCS.v2Credential
			forgedHSBytes := append([]byte(nil), initCS.v2Credential.Bytes...)
			forgedHSBytes[len(forgedHSBytes)-1] ^= 1
			forgedCred.Bytes = forgedHSBytes
			forgedCS.v2Credential = &forgedCred

			checkPool := cert.NewCAPool()
			require.NoError(b, checkPool.AddCA(ca))
			recombined, err := cert.Recombine(cert.Version2, forgedHSBytes, initCert.PublicKey(), tc.curve)
			require.NoError(b, err)
			_, err = checkPool.VerifyCertificate(time.Now(), recombined)
			require.ErrorIs(b, err, cert.ErrSignatureMismatch)
			forgedMsg1 := makeBenchMsg1(b, ca, &forgedCS, 9002)
			forgedPkts, forgedHdrs := fragmentBenchMsg1(b, forgedMsg1, 9002)

			// 1-fragment garbage msg1 (500 bytes): completes reassembly in 1 packet, fails in ReadMessage.
			garbageMsg1 := make([]byte, header.Len+500)
			header.Encode(garbageMsg1, header.Version, header.Handshake, header.HandshakeIX1MLKEM, 0, 1)
			garbagePkts, garbageHdrs := fragmentBenchMsg1(b, garbageMsg1, 9003)

			initFP, err := initCert.Fingerprint()
			require.NoError(b, err)

			viaFor := func(i int) ViaSender {
				return ViaSender{UdpAddr: netip.AddrPortFrom(
					netip.AddrFrom4([4]byte{198, 51, byte(i >> 8), byte(i)}),
					uint16(1024+(i%60000)),
				)}
			}

			b.Run("CookieUnderLoad", func(b *testing.B) {
				hm := newBenchHybridManager(b, ca, respCS)
				future := time.Now().Add(time.Hour)
				for i := range DefaultHandshakeMaxPendingResponders / 2 {
					pr := &kemResponder{localIndex: uint32(100000 + i), remoteIndex: uint32(200000 + i), created: future}
					pr.state.Store(kemResponderPending)
					hm.pendingIndexes.Store(pr.localIndex, pr)
					hm.kem.responders.add(pr)
				}
				require.True(b, hm.kem.underLoad())

				b.ResetTimer()
				for i := range b.N {
					hm.kem.handleIncoming(viaFor(i), validPkts[0], &validHdrs[0])
				}
			})

			b.Run("GarbageMsg1_1Frag", func(b *testing.B) {
				hm := newBenchHybridManager(b, ca, respCS)
				require.False(b, hm.kem.underLoad())

				b.ResetTimer()
				for i := range b.N {
					hm.kem.handleIncoming(viaFor(i), garbagePkts[0], &garbageHdrs[0])
				}
				b.StopTimer()
				require.Zero(b, pendingResponders(hm))
			})

			b.Run("ForgedSigMsg1_FullFrags", func(b *testing.B) {
				hm := newBenchHybridManager(b, ca, respCS)
				require.False(b, hm.kem.underLoad())

				b.ResetTimer()
				for i := range b.N {
					via := viaFor(i)
					for j := range forgedPkts {
						hm.kem.handleIncoming(via, forgedPkts[j], &forgedHdrs[j])
					}
				}
				b.StopTimer()
				require.Zero(b, pendingResponders(hm))
			})

			b.Run("BlocklistedCertMsg1_FullFrags", func(b *testing.B) {
				hm := newBenchHybridManager(b, ca, respCS, initFP)
				require.False(b, hm.kem.underLoad())
				before := hm.metricRejectedBlocklisted.Count()

				b.ResetTimer()
				for i := range b.N {
					via := viaFor(i)
					for j := range validPkts {
						hm.kem.handleIncoming(via, validPkts[j], &validHdrs[j])
					}
				}
				b.StopTimer()
				require.Equal(b, int64(b.N), hm.metricRejectedBlocklisted.Count()-before)
			})

			b.Run("PeerCapRejectedMsg1_FullFrags", func(b *testing.B) {
				hm := newBenchHybridManager(b, ca, respCS)
				pool := cert.NewCAPool()
				require.NoError(b, pool.AddCA(ca))
				cc, err := pool.VerifyCertificate(time.Now(), initCert)
				require.NoError(b, err)
				pk := kemPeerKeyFor(cc)
				future := time.Now().Add(time.Hour)
				for i := range DefaultHandshakeMaxRespondersPerPeer {
					pr := &kemResponder{
						localIndex:  uint32(100000 + i),
						remoteIndex: uint32(200000 + i),
						peerKey:     pk,
						created:     future,
					}
					pr.state.Store(kemResponderPending)
					hm.pendingIndexes.Store(pr.localIndex, pr)
					hm.kem.responders.add(pr)
				}
				require.False(b, hm.kem.underLoad())
				before := hm.metricRejectedPeerRespondersFull.Count()

				b.ResetTimer()
				for i := range b.N {
					via := viaFor(i)
					for j := range validPkts {
						hm.kem.handleIncoming(via, validPkts[j], &validHdrs[j])
					}
				}
				b.StopTimer()
				require.Equal(b, int64(b.N), hm.metricRejectedPeerRespondersFull.Count()-before)
			})

			b.Run("GlobalCapRejectedMsg1_Reassembled", func(b *testing.B) {
				hm := newBenchHybridManager(b, ca, respCS)
				future := time.Now().Add(time.Hour)
				for i := range DefaultHandshakeMaxPendingResponders {
					pr := &kemResponder{
						localIndex:  uint32(100000 + i),
						remoteIndex: uint32(200000 + i),
						created:     future,
					}
					pr.state.Store(kemResponderPending)
					hm.pendingIndexes.Store(pr.localIndex, pr)
					hm.kem.responders.add(pr)
				}
				before := hm.metricRejectedRespondersFull.Count()
				in := inboundInfo{validated: true, fragID: 9001}

				b.ResetTimer()
				for i := range b.N {
					hm.kem.handleMsg1(viaFor(i), validMsg1, in)
				}
				b.StopTimer()
				require.Equal(b, int64(b.N), hm.metricRejectedRespondersFull.Count()-before)
			})
		})
	}
}
