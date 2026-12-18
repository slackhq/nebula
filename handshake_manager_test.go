package nebula

import (
	"log/slog"
	"net/netip"
	"sync"
	"testing"
	"time"

	"github.com/flynn/noise"
	"github.com/gaissmai/bart"
	"github.com/rcrowley/go-metrics"
	"github.com/slackhq/nebula/cert"
	ct "github.com/slackhq/nebula/cert_test"
	"github.com/slackhq/nebula/config"
	"github.com/slackhq/nebula/handshake"
	"github.com/slackhq/nebula/header"
	"github.com/slackhq/nebula/test"
	"github.com/slackhq/nebula/udp"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func Test_NewHandshakeManagerVpnIp(t *testing.T) {
	l := test.NewLogger()
	localrange := netip.MustParsePrefix("10.1.1.1/24")
	ip := netip.MustParseAddr("172.1.1.2")

	preferredRanges := []netip.Prefix{localrange}
	mainHM := newHostMap(l)
	mainHM.preferredRanges.Store(&preferredRanges)

	lh := newTestLighthouse()

	cs := &CertState{
		initiatingVersion: cert.Version1,
		privateKey:        []byte{},
		v1Cert:            &dummyCert{version: cert.Version1},
		v1Credential:      nil,
	}

	blah := NewHandshakeManager(l, mainHM, lh, &udp.NoopConn{}, defaultHandshakeConfig)
	blah.f = &Interface{handshakeManager: blah, pki: &PKI{}, l: l}
	blah.f.pki.cs.Store(cs)

	now := time.Now()
	blah.NextOutboundHandshakeTimerTick(now)

	i := blah.StartHandshake(ip, nil)
	i2 := blah.StartHandshake(ip, nil)
	assert.Same(t, i, i2)

	// Adding something to pending should not affect the main hostmap
	assert.Empty(t, mainHM.Hosts)

	// Confirm they are in the pending index list
	assert.Contains(t, blah.ix.vpnIps, ip)

	// Jump ahead `HandshakeRetries` ticks, offset by one to get the sleep logic right
	for i := 1; i <= DefaultHandshakeRetries+1; i++ {
		now = now.Add(time.Duration(i) * DefaultHandshakeTryInterval)
		blah.NextOutboundHandshakeTimerTick(now)
	}

	// Confirm they are still in the pending index list
	assert.Contains(t, blah.ix.vpnIps, ip)

	// Tick 1 more time, a minute will certainly flush it out
	blah.NextOutboundHandshakeTimerTick(now.Add(time.Minute))

	// Confirm they have been removed
	assert.NotContains(t, blah.ix.vpnIps, ip)
}

func testCountTimerWheelEntries[T any](tw *LockingTimerWheel[T]) (c int) {
	for _, i := range tw.t.wheel {
		n := i.Head
		for n != nil {
			c++
			n = n.Next
		}
	}
	return c
}

type mockEncWriter struct {
}

func (mw *mockEncWriter) SendMessageToVpnAddr(_ header.MessageType, _ header.MessageSubType, _ netip.Addr, _, _, _ []byte) {
	return
}

func (mw *mockEncWriter) SendVia(via *HostInfo, relay *Relay, ad, nb, out []byte, nocopy bool, q int) {
	return
}

func (mw *mockEncWriter) SendMessageToHostInfo(_ header.MessageType, _ header.MessageSubType, _ *HostInfo, _, _, _ []byte) {
	return
}

func (mw *mockEncWriter) Handshake(_ netip.Addr) {}

func (mw *mockEncWriter) GetHostInfo(_ netip.Addr) *HostInfo {
	return nil
}

func (mw *mockEncWriter) GetCertState() *CertState {
	return &CertState{initiatingVersion: cert.Version2}
}

func TestValidatePeerCert(t *testing.T) {
	l := test.NewLogger()

	myNetwork := netip.MustParsePrefix("10.0.0.1/24")
	myAddrTable := new(bart.Lite)
	myAddrTable.Insert(netip.PrefixFrom(myNetwork.Addr(), myNetwork.Addr().BitLen()))
	myNetTable := new(bart.Lite)
	myNetTable.Insert(myNetwork.Masked())

	newHM := func() *HandshakeManager {
		hm := NewHandshakeManager(l, newHostMap(l), newTestLighthouse(), &udp.NoopConn{}, defaultHandshakeConfig)
		hm.f = &Interface{
			handshakeManager:   hm,
			pki:                &PKI{},
			l:                  l,
			myVpnAddrsTable:    myAddrTable,
			myVpnNetworksTable: myNetTable,
			lightHouse:         hm.lightHouse,
		}
		return hm
	}

	cached := func(networks ...netip.Prefix) *cert.CachedCertificate {
		return &cert.CachedCertificate{
			Certificate: &dummyCert{name: "peer", networks: networks},
		}
	}

	via := ViaSender{
		UdpAddr:   netip.MustParseAddrPort("198.51.100.7:4242"),
		IsRelayed: true, // skip the remote allow list (covered separately)
	}

	t.Run("addr inside our networks sets anyVpnAddrsInCommon", func(t *testing.T) {
		hm := newHM()
		// 10.0.0.2 falls inside our 10.0.0.0/24
		addrs, common, ok := hm.validatePeerCert(via, cached(netip.MustParsePrefix("10.0.0.2/24")))
		assert.True(t, ok)
		assert.True(t, common)
		assert.Equal(t, []netip.Addr{netip.MustParseAddr("10.0.0.2")}, addrs)
	})

	t.Run("addr outside our networks leaves anyVpnAddrsInCommon false", func(t *testing.T) {
		hm := newHM()
		addrs, common, ok := hm.validatePeerCert(via, cached(netip.MustParsePrefix("192.168.1.5/24")))
		assert.True(t, ok)
		assert.False(t, common)
		assert.Equal(t, []netip.Addr{netip.MustParseAddr("192.168.1.5")}, addrs)
	})

	t.Run("any matching network is enough", func(t *testing.T) {
		hm := newHM()
		addrs, common, ok := hm.validatePeerCert(via, cached(
			netip.MustParsePrefix("192.168.1.5/24"),
			netip.MustParsePrefix("10.0.0.42/24"),
		))
		assert.True(t, ok)
		assert.True(t, common)
		assert.Len(t, addrs, 2)
	})

	t.Run("self-handshake is rejected", func(t *testing.T) {
		hm := newHM()
		// 10.0.0.1 is in myVpnAddrsTable
		addrs, common, ok := hm.validatePeerCert(via, cached(netip.MustParsePrefix("10.0.0.1/24")))
		assert.False(t, ok)
		assert.False(t, common)
		assert.Nil(t, addrs)
	})

	t.Run("cert with no networks is rejected", func(t *testing.T) {
		hm := newHM()
		addrs, common, ok := hm.validatePeerCert(via, cached())
		assert.False(t, ok)
		assert.False(t, common)
		assert.Nil(t, addrs)
	})
}

func TestHandleIncomingDispatch(t *testing.T) {
	l := test.NewLogger()

	newHM := func() *HandshakeManager {
		hm := NewHandshakeManager(l, newHostMap(l), newTestLighthouse(), &udp.NoopConn{}, defaultHandshakeConfig)
		hm.f = &Interface{
			handshakeManager: hm,
			pki:              &PKI{},
			l:                l,
		}
		return hm
	}

	via := ViaSender{
		UdpAddr:   netip.MustParseAddrPort("198.51.100.7:4242"),
		IsRelayed: true, // bypass remote allow list
	}

	// A packet body of zero length is fine for these tests: dispatch is
	// gated on header fields, and we assert that we never reach noise/cert
	// processing for any of the malformed shapes here.
	pkt := make([]byte, header.Len)

	t.Run("unsupported subtype dropped", func(t *testing.T) {
		hm := newHM()
		h := &header.H{Type: header.Handshake, Subtype: header.MessageSubType(99), MessageCounter: 1}
		hm.HandleIncoming(via, pkt, h)
		assert.Empty(t, hm.ix.indexes, "no pending handshake should be created")
		assert.Zero(t, hm.kem.pendingIndexesLen(), "no pending handshake should be created")
	})

	t.Run("stage-1 with non-zero RemoteIndex dropped", func(t *testing.T) {
		hm := newHM()
		h := &header.H{
			Type:           header.Handshake,
			Subtype:        header.HandshakeIXPSK0,
			RemoteIndex:    0xdeadbeef,
			MessageCounter: 1,
		}
		hm.HandleIncoming(via, pkt, h)
		assert.Empty(t, hm.ix.indexes, "spoofed stage-1 must not create a pending machine")
	})

	t.Run("continuation with no matching pending index dropped", func(t *testing.T) {
		hm := newHM()
		h := &header.H{
			Type:           header.Handshake,
			Subtype:        header.HandshakeIXPSK0,
			RemoteIndex:    0xcafef00d,
			MessageCounter: 2,
		}
		hm.HandleIncoming(via, pkt, h)
		assert.Empty(t, hm.ix.indexes, "orphan stage-2 must not create state")
	})
}

func TestBlocklistedHandshakeLogLevelAndCounter(t *testing.T) {
	ca, _, caKey, _ := ct.NewTestCaCert(cert.Version2, cert.Curve_CURVE25519, time.Time{}, time.Time{}, nil, nil, nil)
	pool := ct.NewTestCAPool(ca)

	newCredential := func(name, network string) (cert.Certificate, *handshake.Credential) {
		c, _, rawKey, _ := ct.NewTestCert(cert.Version2, cert.Curve_CURVE25519, ca, caKey,
			name, ca.NotBefore(), ca.NotAfter(), []netip.Prefix{netip.MustParsePrefix(network)}, nil, nil)
		privateKey, _, _, err := cert.UnmarshalPrivateKeyFromPEM(rawKey)
		require.NoError(t, err)
		cred, err := handshake.NewCredential(c, privateKey, noise.CipherChaChaPoly)
		require.NoError(t, err)
		return c, cred
	}

	initiatorCert, initiatorCredential := newCredential("initiator", "10.0.0.1/24")
	responderCert, responderCredential := newCredential("responder", "10.0.0.2/24")
	fingerprint, err := initiatorCert.Fingerprint()
	require.NoError(t, err)
	pool.BlocklistFingerprint(fingerprint)

	initiator, err := handshake.NewMachine(cert.Version2,
		func(cert.Version) *handshake.Credential { return initiatorCredential },
		func(c cert.Certificate) (*cert.CachedCertificate, error) {
			return pool.VerifyCertificate(time.Now(), c)
		},
		func() (uint32, error) { return 1, nil }, true, header.HandshakeIXPSK0)
	require.NoError(t, err)
	packet, err := initiator.Initiate(nil)
	require.NoError(t, err)

	handler := &capturingHandler{}
	logger := slog.New(handler)
	pki := &PKI{}
	pki.cs.Store(&CertState{initiatingVersion: cert.Version2, v2Credential: responderCredential})
	pki.caPool.Store(pool)
	hm := NewHandshakeManager(logger, nil, nil, nil, defaultHandshakeConfig)
	hm.metricRejectedBlocklisted = metrics.NewCounter()
	hm.f = &Interface{pki: pki, l: logger}
	via := ViaSender{UdpAddr: netip.MustParseAddrPort("198.51.100.7:4242")}

	hm.ix.beginHandshake(via, packet)
	entry := findEntry(t, handler.entries, "Failed to process handshake packet")
	assert.Equal(t, slog.LevelDebug, entry.Level)
	require.ErrorIs(t, entry.Attrs["error"].(error), cert.ErrBlockListed)
	assert.Equal(t, int64(1), hm.metricRejectedBlocklisted.Count())

	handler.entries = nil
	hm.ix.beginHandshake(via, nil)
	entry = findEntry(t, handler.entries, "Failed to process handshake packet")
	assert.Equal(t, slog.LevelError, entry.Level)
	assert.Equal(t, int64(1), hm.metricRejectedBlocklisted.Count())

	// The initiator sees the same rejection in continueHandshake, after a
	// responder has accepted its first packet and sent a valid reply.
	cleanPool := ct.NewTestCAPool(ca)
	responder, err := handshake.NewMachine(cert.Version2,
		func(cert.Version) *handshake.Credential { return responderCredential },
		func(c cert.Certificate) (*cert.CachedCertificate, error) {
			return cleanPool.VerifyCertificate(time.Now(), c)
		},
		func() (uint32, error) { return 2, nil }, false, header.HandshakeIXPSK0)
	require.NoError(t, err)
	response, _, err := responder.ProcessPacket(nil, packet)
	require.NoError(t, err)

	responderFingerprint, err := responderCert.Fingerprint()
	require.NoError(t, err)
	pool.BlocklistFingerprint(responderFingerprint)

	initiatingHM := NewHandshakeManager(logger, nil, nil, nil, defaultHandshakeConfig)
	initiatingHM.metricRejectedBlocklisted = metrics.NewCounter()
	initiatingHM.f = &Interface{l: logger}
	hh := &ixOutbound{
		HandshakeHostInfo: HandshakeHostInfo{
			machine:  initiator,
			hostinfo: &HostInfo{localIndexId: 1, vpnAddrs: []netip.Addr{netip.MustParseAddr("10.0.0.2")}},
		},
	}
	initiatingHM.ix.indexes[1] = hh
	initiatingHM.pendingIndexes.Store(uint32(1), hh)
	via.IsRelayed = true // skip the remote allow list before certificate validation
	initiatingHM.ix.continueHandshake(via, hh, response)
	assert.Equal(t, int64(1), initiatingHM.metricRejectedBlocklisted.Count())
	assert.True(t, initiator.Failed())
	assert.Empty(t, initiatingHM.ix.indexes, "a handshake whose Machine failed is no longer pending")
}

// Test_PendingHandshakeHasRemotes covers create-tunnel -address: a pending hostinfo must already
// carry its RemoteList when StartHandshake runs its callback, so SetRemote there, before the
// handshake loop has run, is safe and the address becomes one the handshake is sent to.
func Test_PendingHandshakeHasRemotes(t *testing.T) {
	l := test.NewLogger()
	mainHM := newHostMap(l)
	preferredRanges := []netip.Prefix{}
	mainHM.preferredRanges.Store(&preferredRanges)

	hm := NewHandshakeManager(l, mainHM, newTestLighthouse(), &udp.NoopConn{}, defaultHandshakeConfig)

	vpnIp := netip.MustParseAddr("172.1.1.2")
	remote := netip.MustParseAddrPort("192.168.1.9:4242")

	hi := hm.StartHandshake(vpnIp, func(hh *HandshakeHostInfo) {
		require.NotNil(t, hh.hostinfo.remotes, "a pending handshake must never be without its RemoteList")
		hh.hostinfo.SetRemote(remote)
	})
	assert.Contains(t, hi.remotes.CopyAddrs(preferredRanges), remote, "the handshake must be sent to the supplied remote")
	assert.Equal(t, remote, hi.GetRemote())

	// A RemoteList keeps one learned address per host, so a second remote replaces the
	// first — the same behaviour change-remote has on an established tunnel.
	other := netip.MustParseAddrPort("192.168.1.10:4242")
	hi.SetRemote(other)
	assert.Equal(t, []netip.AddrPort{other}, hi.remotes.CopyAddrs(preferredRanges))
	assert.Equal(t, other, hi.GetRemote())
}

// newRemotesRaceFixture builds a handshake manager with an established tunnel to vpnAddr whose
// RemoteList is the lighthouse's cached list, the state every teardown-during-handshake race starts from.
func newRemotesRaceFixture(t *testing.T, vpnAddr netip.Addr) (*HandshakeManager, *Interface, *HostInfo) {
	t.Helper()
	l := test.NewLogger()
	mainHM := newHostMap(l)
	preferredRanges := []netip.Prefix{}
	mainHM.preferredRanges.Store(&preferredRanges)

	lh := newTestLighthouse()
	hm := NewHandshakeManager(l, mainHM, lh, &udp.NoopConn{}, defaultHandshakeConfig)
	f := &Interface{hostMap: mainHM, lightHouse: lh, handshakeManager: hm, l: l}
	hm.f = f

	established := &HostInfo{
		vpnAddrs:      []netip.Addr{vpnAddr},
		localIndexId:  1,
		remoteIndexId: 101,
		remotes:       lh.QueryCache([]netip.Addr{vpnAddr}),
	}
	mainHM.Lock()
	mainHM.unlockedAddHostInfo(established, f)
	mainHM.Unlock()

	return hm, f, established
}

// With no handshake pending, tearing down the last tunnel still evicts the list.
func Test_CloseTunnelEvictsWithoutPendingHandshake(t *testing.T) {
	vpnAddr := netip.MustParseAddr("172.1.1.2")
	_, f, established := newRemotesRaceFixture(t, vpnAddr)

	f.closeTunnel(established)
	assert.NotContains(t, f.hostMap.Hosts, vpnAddr)
	assert.NotContains(t, f.lightHouse.addrMap, vpnAddr)
}

// Tearing down the last established tunnel while an outbound handshake is pending
// must leave the peer's RemoteList in the lighthouse cache so the pending handshake
// keeps seeing new addresses (and preserves any explicit remote set on it).
func Test_CloseTunnelPreservesRemotesWithPendingHandshake(t *testing.T) {
	vpnAddr := netip.MustParseAddr("172.1.1.2")
	explicit := netip.MustParseAddrPort("192.0.2.1:4242")
	learned := netip.MustParseAddrPort("198.51.100.7:4242")

	for _, tc := range []struct {
		name  string
		start func(*HandshakeManager, netip.Addr, func(*HandshakeHostInfo)) *HostInfo
	}{
		{"ix", func(hm *HandshakeManager, ip netip.Addr, cb func(*HandshakeHostInfo)) *HostInfo {
			return hm.ix.startHandshake(ip, cb)
		}},
		{"kem", func(hm *HandshakeManager, ip netip.Addr, cb func(*HandshakeHostInfo)) *HostInfo {
			return hm.kem.startHandshake(ip, cb)
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			hm, f, established := newRemotesRaceFixture(t, vpnAddr)
			pending := tc.start(hm, vpnAddr, func(hh *HandshakeHostInfo) {
				hh.hostinfo.SetRemote(explicit)
			})
			require.Same(t, established.remotes, pending.remotes)

			f.closeTunnel(established)
			assert.NotContains(t, f.hostMap.Hosts, vpnAddr)
			assert.Same(t, pending.remotes, f.lightHouse.addrMap[vpnAddr], "pending handshake's RemoteList must stay cached")
			assert.Contains(t, pending.remotes.CopyAddrs(nil), explicit, "explicit remote must survive tunnel close")

			// A later lighthouse update populates the same list.
			f.lightHouse.QueryCache([]netip.Addr{vpnAddr}).LearnRemote(netip.MustParseAddr("172.1.1.1"), learned)
			addrs := pending.remotes.CopyAddrs(nil)
			assert.Contains(t, addrs, explicit)
			assert.Contains(t, addrs, learned)
		})
	}

	t.Run("multi-ip secondary address", func(t *testing.T) {
		primary := netip.MustParseAddr("172.1.1.2")
		secondary := netip.MustParseAddr("172.1.1.3")
		hm, f, established := newRemotesRaceFixture(t, primary)

		// Upgrade the established tunnel and lighthouse cache to two VPN addresses.
		f.hostMap.Lock()
		f.hostMap.unlockedDeleteHostInfo(established)
		established.vpnAddrs = []netip.Addr{primary, secondary}
		established.remotes = f.lightHouse.QueryCache(established.vpnAddrs)
		f.lightHouse.Lock()
		f.lightHouse.addrMap[secondary] = established.remotes
		f.lightHouse.Unlock()
		f.hostMap.unlockedAddHostInfo(established, f)
		f.hostMap.Unlock()

		pending := hm.ix.startHandshake(secondary, nil)
		require.Same(t, established.remotes, pending.remotes)

		f.closeTunnel(established)
		assert.Same(t, pending.remotes, f.lightHouse.addrMap[primary])
		assert.Same(t, pending.remotes, f.lightHouse.addrMap[secondary])
	})
}

// A responder completing after closeTunnel evicted the prior list must be attached to
// the lighthouse's live RemoteList, not an orphaned one.
func Test_CheckAndCompleteAttachesLiveRemotesAfterCloseTunnel(t *testing.T) {
	vpnAddr := netip.MustParseAddr("172.1.1.2")
	hm, f, established := newRemotesRaceFixture(t, vpnAddr)
	oldList := established.remotes

	// Simulate closeTunnel running before CheckAndComplete takes hostMap.Lock().
	f.closeTunnel(established)
	require.NotContains(t, f.lightHouse.addrMap, vpnAddr)

	responder := &HostInfo{
		vpnAddrs:        []netip.Addr{vpnAddr},
		localIndexId:    2,
		remoteIndexId:   202,
		ConnectionState: &ConnectionState{},
	}
	_, err := hm.CheckAndComplete(responder, f)
	require.NoError(t, err)
	require.NotNil(t, responder.remotes)
	assert.NotSame(t, oldList, responder.remotes)
	assert.Same(t, f.lightHouse.addrMap[vpnAddr], responder.remotes)

	learned := netip.MustParseAddrPort("203.0.113.9:4242")
	f.lightHouse.QueryCache([]netip.Addr{vpnAddr}).LearnRemote(vpnAddr, learned)
	assert.Contains(t, responder.remotes.CopyAddrs(nil), learned)
}

// Concurrent StartHandshake and closeTunnel must never leave a pending handshake
// holding an evicted RemoteList.
func Test_CloseTunnelAndStartHandshakeRace(t *testing.T) {
	vpnAddr := netip.MustParseAddr("172.1.1.2")
	hm, f, established := newRemotesRaceFixture(t, vpnAddr)
	f.closeTunnel(established)

	const iters = 500
	var wg sync.WaitGroup
	wg.Add(2)

	go func() {
		defer wg.Done()
		for i := range uint32(iters) {
			hi := &HostInfo{
				vpnAddrs:      []netip.Addr{vpnAddr},
				localIndexId:  1000 + i,
				remoteIndexId: 2000 + i,
				remotes:       f.lightHouse.QueryCache([]netip.Addr{vpnAddr}),
			}
			f.hostMap.Lock()
			f.hostMap.unlockedAddHostInfo(hi, f)
			f.hostMap.Unlock()
			f.closeTunnel(hi)
		}
	}()

	go func() {
		defer wg.Done()
		for i := range iters {
			var pending *HostInfo
			if i%2 == 0 {
				pending = hm.ix.startHandshake(vpnAddr, nil)
			} else {
				pending = hm.kem.startHandshake(vpnAddr, nil)
			}
			f.lightHouse.RLock()
			cached := f.lightHouse.addrMap[vpnAddr]
			f.lightHouse.RUnlock()
			assert.Same(t, pending.remotes, cached, "pending handshake must stay attached to lighthouse cache")
			hm.DeleteHostInfo(pending)
		}
	}()

	wg.Wait()
}

func TestECMPGateways(t *testing.T) {
	g := newECMPGateways()
	gw := netip.MustParseAddr("10.128.0.2")
	other := netip.MustParseAddr("10.128.0.9")

	// A timeout for an address the routing path never asked about is not kept, so the table only ever holds gateways
	g.markDown(other)
	assert.Empty(t, g.up)

	assert.True(t, g.isUp(gw), "a gateway seen for the first time is up")
	assert.Len(t, g.up, 1)

	g.markDown(gw)
	assert.False(t, g.isUp(gw))

	g.markUp(other, gw)
	assert.True(t, g.isUp(gw), "a completed handshake marks the gateway up")
	assert.Len(t, g.up, 1)
}

// A retry left in the timer wheel by an ended hybrid attempt must not make the next attempt to the same host send msg1
// twice in one tick.
func TestEndedAttemptRetryIgnored(t *testing.T) {
	run := func(t *testing.T, cs *CertState) {
		hm, conn := newFragTestManager(t)
		if cs != nil {
			hm.f.pki.cs.Store(cs)
		}
		hm.mainHostMap.preferredRanges.Store(&[]netip.Prefix{})
		hm.f.relayManager = &relayManager{l: hm.l, hostmap: hm.mainHostMap}
		vpnAddr := netip.MustParseAddr("10.0.0.2")
		remote := netip.MustParseAddrPort("192.0.2.2:4242")
		start := func() *HandshakeHostInfo {
			var hh *HandshakeHostInfo
			hm.StartHandshake(vpnAddr, func(h *HandshakeHostInfo) {
				hh = h
				h.hostinfo.remotes.LearnRemote(vpnAddr, remote)
			})
			return hh
		}
		now := time.Now()
		// The first tick only sets the wheel's clock.
		hm.NextOutboundHandshakeTimerTick(now)
		// untilSent ticks until something is sent and returns how many packets went out in that tick.
		untilSent := func() int {
			for range 5 {
				now = now.Add(hm.config.tryInterval)
				hm.NextOutboundHandshakeTimerTick(now)
				if n := len(conn.take()); n > 0 {
					return n
				}
			}
			return 0
		}

		first := start()
		firstN := untilSent()
		require.Positive(t, firstN, "the first attempt sends msg1")
		require.Equal(t, int64(1), first.counter)

		// The first attempt ends with its retry still in the wheel, and a new one starts.
		hm.DeleteHostInfo(first.hostinfo)
		second := start()
		require.NotSame(t, first, second)
		assert.Equal(t, firstN, untilSent(), "the new attempt sends msg1 once")
		assert.Equal(t, int64(1), second.counter, "and counts one try")
	}

	t.Run("classical", func(t *testing.T) {
		run(t, nil)
	})

	t.Run("hybrid", func(t *testing.T) {
		ca, _, caKey, _ := ct.NewTestCaCert(cert.Version2, cert.Curve_Ed25519_MLKEM768_MLDSA65, time.Time{}, time.Time{}, nil, nil, nil)
		c, _, keyPEM, _ := ct.NewTestCert(cert.Version2, cert.Curve_Ed25519_MLKEM768_MLDSA65, ca, caKey, "me", time.Time{}, time.Time{}, []netip.Prefix{netip.MustParsePrefix("10.0.0.1/24")}, nil, nil)
		key, _, curve, err := cert.UnmarshalPrivateKeyFromPEM(keyPEM)
		require.NoError(t, err)
		cs, err := newCertState(cert.Version2, nil, c, false, curve, key, "aes")
		require.NoError(t, err)
		run(t, cs)
	})
}

// A responder's handshake is pending for as long as its Machine waits for the peer. A classical one never does: the
// index its Machine took is released when the tunnel is up, and one the Machine refuses takes no index at all.
func TestResponderPendingFollowsMachine(t *testing.T) {
	ca, _, caKey, _ := ct.NewTestCaCert(cert.Version2, cert.Curve_CURVE25519, time.Time{}, time.Time{}, nil, nil, nil)
	pool := ct.NewTestCAPool(ca)
	certState := func(name, network string) *CertState {
		c, _, keyPEM, _ := ct.NewTestCert(cert.Version2, cert.Curve_CURVE25519, ca, caKey, name, time.Time{}, time.Time{}, []netip.Prefix{netip.MustParsePrefix(network)}, nil, nil)
		key, _, curve, err := cert.UnmarshalPrivateKeyFromPEM(keyPEM)
		require.NoError(t, err)
		cs, err := newCertState(cert.Version2, nil, c, false, curve, key, "aes")
		require.NoError(t, err)
		return cs
	}
	responder := certState("responder", "10.0.0.1/24")
	msg1From := func(cs *CertState) ([]byte, *header.H) {
		m, err := handshake.NewMachine(cert.Version2, cs.GetCredential,
			func(c cert.Certificate) (*cert.CachedCertificate, error) {
				return pool.VerifyCertificate(time.Now(), c)
			},
			func() (uint32, error) { return 777, nil }, true, header.HandshakeIXPSK0)
		require.NoError(t, err)
		msg1, err := m.Initiate(nil)
		require.NoError(t, err)
		h := &header.H{}
		require.NoError(t, h.Parse(msg1))
		return msg1, h
	}
	newHM := func() (*HandshakeManager, *fragRecordingConn) {
		hm, conn := newFragTestManager(t)
		hm.f.pki.cs.Store(responder)
		hm.f.pki.caPool.Store(pool)
		hm.f.lightHouse = hm.lightHouse
		hm.f.hostMap = hm.mainHostMap
		hm.f.myVpnAddrsTable = responder.myVpnAddrsTable
		hm.f.myVpnNetworksTable = responder.myVpnNetworksTable
		hm.f.writers = []udp.Conn{conn}
		return hm, conn
	}
	via := ViaSender{UdpAddr: netip.MustParseAddrPort("192.0.2.1:4242")}
	peer := netip.MustParseAddr("10.0.0.2")

	t.Run("complete with msg1", func(t *testing.T) {
		hm, conn := newHM()
		msg1, h := msg1From(certState("initiator", "10.0.0.2/24"))
		hm.HandleIncoming(via, msg1, h)
		assert.Empty(t, hm.ix.indexes, "its Machine is complete, so nothing is pending")
		tunnel := hm.mainHostMap.QueryVpnAddr(peer)
		require.NotNil(t, tunnel)
		assert.Len(t, conn.take(), 1, "msg2")

		// A repeat is refused by the Machine built for it and answered with the first msg2.
		hm.HandleIncoming(via, msg1, h)
		assert.Empty(t, hm.ix.indexes)
		assert.Same(t, tunnel, hm.mainHostMap.QueryVpnAddr(peer))
		assert.Len(t, conn.take(), 1, "the same msg2 again")
	})

	t.Run("a peer we refuse", func(t *testing.T) {
		hm, conn := newHM()
		// Its certificate has our own address.
		msg1, h := msg1From(certState("me too", "10.0.0.1/24"))
		hm.HandleIncoming(via, msg1, h)
		assert.Empty(t, hm.ix.indexes)
		assert.Nil(t, hm.mainHostMap.QueryVpnAddr(netip.MustParseAddr("10.0.0.1")))
		assert.Empty(t, conn.take())
	})
}

func TestContinueAsResponderRemoteAllowList(t *testing.T) {
	ca, _, caKey, _ := ct.NewTestCaCert(cert.Version2, cert.Curve_CURVE25519, time.Time{}, time.Time{}, nil, nil, nil)
	pool := ct.NewTestCAPool(ca)
	certState := func(name, network string) *CertState {
		c, _, keyPEM, _ := ct.NewTestCert(cert.Version2, cert.Curve_CURVE25519, ca, caKey, name, time.Time{}, time.Time{}, []netip.Prefix{netip.MustParsePrefix(network)}, nil, nil)
		key, _, curve, err := cert.UnmarshalPrivateKeyFromPEM(keyPEM)
		require.NoError(t, err)
		cs, err := newCertState(cert.Version2, nil, c, false, curve, key, "aes")
		require.NoError(t, err)
		return cs
	}

	responderCS := certState("responder", "10.0.0.1/24")
	initiatorCS := certState("initiator", "10.0.0.2/24")
	verifier := func(c cert.Certificate) (*cert.CachedCertificate, error) {
		return pool.VerifyCertificate(time.Now(), c)
	}

	initM, err := handshake.NewMachine(cert.Version2, initiatorCS.GetCredential, verifier, func() (uint32, error) { return 11, nil }, true, header.HandshakeIXPSK0)
	require.NoError(t, err)
	msg1, err := initM.Initiate(nil)
	require.NoError(t, err)

	respM, err := handshake.NewMachine(cert.Version2, responderCS.GetCredential, verifier, func() (uint32, error) { return 22, nil }, false, header.HandshakeIXPSK0)
	require.NoError(t, err)

	hm, conn := newFragTestManager(t)
	hm.f.pki.cs.Store(responderCS)
	hm.f.pki.caPool.Store(pool)
	hm.f.lightHouse = hm.lightHouse
	hm.f.hostMap = hm.mainHostMap
	hm.f.myVpnAddrsTable = responderCS.myVpnAddrsTable
	hm.f.myVpnNetworksTable = responderCS.myVpnNetworksTable
	hm.f.writers = []udp.Conn{conn}
	cm, err := newConnectionManagerFromConfig(hm.l, config.NewC(hm.l), hm.mainHostMap, &Punchy{})
	require.NoError(t, err)
	cm.intf = hm.f
	hm.f.connectionManager = cm

	c := config.NewC(test.NewLogger())
	require.NoError(t, c.LoadString(`lighthouse: {remote_allow_ranges: {"10.0.0.2/32": {"198.51.100.0/24": false}}}`))
	ral, err := NewRemoteAllowListFromConfig(c, "lighthouse.remote_allow_list", "lighthouse.remote_allow_ranges")
	require.NoError(t, err)
	hm.lightHouse.remoteAllowList.Store(ral)

	peer := netip.MustParseAddr("10.0.0.2")
	initialRemote := netip.MustParseAddrPort("192.0.2.1:4242")
	deniedVia := ViaSender{UdpAddr: netip.MustParseAddrPort("198.51.100.5:4242")}
	allowedVia := ViaSender{UdpAddr: netip.MustParseAddrPort("192.0.2.9:4242")}

	pr := &kemResponder{
		localIndex:  22,
		remoteIndex: 11,
		vpnAddrs:    []netip.Addr{peer},
		machine:     respM,
		msg1:        msg1[header.Len:],
		from:        ViaSender{UdpAddr: initialRemote},
	}
	addTestResponder(hm, pr)
	stageBefore := respM.MessageIndex()

	// A packet from a disallowed UDP remote must be dropped without advancing the machine or changing remote.
	pr.Lock()
	hm.kem.readMsg3(deniedVia, pr, msg1)
	pr.Unlock()
	assert.Same(t, pr, hm.kem.pending(pr.localIndex), "pending responder must remain tracked")
	assert.Equal(t, stageBefore, respM.MessageIndex(), "machine must not advance on disallowed remote")
	assert.False(t, respM.Failed())
	assert.Equal(t, initialRemote, pr.from.UdpAddr, "remote must not change")
	assert.Nil(t, hm.mainHostMap.QueryVpnAddr(peer), "tunnel must not be installed")

	// The same packet from an allowed UDP remote advances the machine, completes the handshake, and updates remote.
	pr.Lock()
	hm.kem.readMsg3(allowedVia, pr, msg1)
	pr.Unlock()
	assert.Nil(t, hm.kem.pending(pr.localIndex))
	assert.Greater(t, respM.MessageIndex(), stageBefore)
	installed := hm.mainHostMap.QueryVpnAddr(peer)
	require.NotNil(t, installed)
	assert.Equal(t, allowedVia.UdpAddr, installed.GetRemote())
}
