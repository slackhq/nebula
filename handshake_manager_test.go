package nebula

import (
	"crypto/sha256"
	"log/slog"
	"net/netip"
	"sync"
	"testing"
	"time"

	"github.com/DefinedNet/noise"
	"github.com/gaissmai/bart"
	"github.com/rcrowley/go-metrics"
	"github.com/slackhq/nebula/cert"
	ct "github.com/slackhq/nebula/cert_test"
	"github.com/slackhq/nebula/config"
	"github.com/slackhq/nebula/handshake"
	"github.com/slackhq/nebula/handshake/fragment"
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
	assert.Contains(t, blah.vpnIps, ip)

	// Jump ahead `HandshakeRetries` ticks, offset by one to get the sleep logic right
	for i := 1; i <= DefaultHandshakeRetries+1; i++ {
		now = now.Add(time.Duration(i) * DefaultHandshakeTryInterval)
		blah.NextOutboundHandshakeTimerTick(now)
	}

	// Confirm they are still in the pending index list
	assert.Contains(t, blah.vpnIps, ip)

	// Tick 1 more time, a minute will certainly flush it out
	blah.NextOutboundHandshakeTimerTick(now.Add(time.Minute))

	// Confirm they have been removed
	assert.NotContains(t, blah.vpnIps, ip)
}

func testCountTimerWheelEntries(tw *LockingTimerWheel[outboundRetry]) (c int) {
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
		assert.Empty(t, hm.indexes, "no pending handshake should be created")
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
		assert.Empty(t, hm.indexes, "spoofed stage-1 must not create a pending machine")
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
		assert.Empty(t, hm.indexes, "orphan stage-2 must not create state")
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
		certBytes, err := c.MarshalForHandshakes()
		require.NoError(t, err)
		cipherSuite := noise.NewCipherSuite(noise.DH25519, noise.CipherChaChaPoly, noise.HashSHA256)
		cred, err := handshake.NewCredential(c, certBytes, privateKey, cipherSuite)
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

	h := &header.H{}
	require.NoError(t, h.Parse(packet))
	hm.beginHandshake(via, packet, h, inboundInfo{})
	entry := findEntry(t, handler.entries, "Failed to process handshake packet")
	assert.Equal(t, slog.LevelDebug, entry.Level)
	require.ErrorIs(t, entry.Attrs["error"].(error), cert.ErrBlockListed)
	assert.Equal(t, int64(1), hm.metricRejectedBlocklisted.Count())

	handler.entries = nil
	hm.beginHandshake(via, nil, h, inboundInfo{})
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
	hh := &HandshakeHostInfo{
		machine:  initiator,
		hostinfo: &HostInfo{localIndexId: 1, vpnAddrs: []netip.Addr{netip.MustParseAddr("10.0.0.2")}},
	}
	initiatingHM.indexes[1] = hh
	via.IsRelayed = true // skip the remote allow list before certificate validation
	initiatingHM.continueHandshake(via, hh, response, false)
	assert.Equal(t, int64(1), initiatingHM.metricRejectedBlocklisted.Count())
	assert.True(t, initiator.Failed())
	assert.Empty(t, initiatingHM.indexes, "a handshake whose Machine failed is no longer pending")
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

// A retry left in the timer wheel by an ended attempt must not make the next attempt to the same host send msg1 twice
// in one tick.
func TestEndedAttemptRetryIgnored(t *testing.T) {
	hm, conn := newFragTestManager(t)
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
	require.Equal(t, 1, untilSent(), "the first attempt sends msg1")
	require.Equal(t, int64(1), first.counter)

	// The first attempt ends with its retry still in the wheel, and a new one starts.
	hm.DeleteHostInfo(first.hostinfo)
	second := start()
	require.NotSame(t, first, second)
	assert.Equal(t, 1, untilSent(), "the new attempt sends msg1 once")
	assert.Equal(t, int64(1), second.counter, "and counts one try")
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
		assert.Empty(t, hm.indexes, "its Machine is complete, so nothing is pending")
		tunnel := hm.mainHostMap.QueryVpnAddr(peer)
		require.NotNil(t, tunnel)
		assert.Len(t, conn.take(), 1, "msg2")

		// A repeat is refused by the Machine built for it and answered with the first msg2.
		hm.HandleIncoming(via, msg1, h)
		assert.Empty(t, hm.indexes)
		assert.Same(t, tunnel, hm.mainHostMap.QueryVpnAddr(peer))
		assert.Len(t, conn.take(), 1, "the same msg2 again")
	})

	t.Run("a peer we refuse", func(t *testing.T) {
		hm, conn := newHM()
		// Its certificate has our own address.
		msg1, h := msg1From(certState("me too", "10.0.0.1/24"))
		hm.HandleIncoming(via, msg1, h)
		assert.Empty(t, hm.indexes)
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

	hostinfo := &HostInfo{
		localIndexId:  22,
		remoteIndexId: 11,
		vpnAddrs:      []netip.Addr{peer},
		remotes:       hm.lightHouse.QueryCache([]netip.Addr{peer}),
	}
	hostinfo.setHandshakePackets(msg1[header.Len:], nil)
	hostinfo.SetRemote(initialRemote)

	hh := &HandshakeHostInfo{
		hostinfo:  hostinfo,
		machine:   respM,
		startTime: time.Now(),
	}
	hm.indexes[hostinfo.localIndexId] = hh
	stageBefore := respM.MessageIndex()

	// A packet from a disallowed UDP remote must be dropped without advancing the machine or changing remote.
	hm.continueAsResponder(deniedVia, hh, msg1, false)
	assert.Same(t, hh, hm.queryIndex(hostinfo.localIndexId), "pending responder must remain tracked")
	assert.Equal(t, stageBefore, respM.MessageIndex(), "machine must not advance on disallowed remote")
	assert.False(t, respM.Failed())
	assert.Equal(t, initialRemote, hostinfo.GetRemote(), "remote must not change")
	assert.Nil(t, hm.mainHostMap.QueryVpnAddr(peer), "tunnel must not be installed")

	// The same packet from an allowed UDP remote advances the machine, completes the handshake, and updates remote.
	hm.continueAsResponder(allowedVia, hh, msg1, false)
	assert.Nil(t, hm.queryIndex(hostinfo.localIndexId))
	assert.Greater(t, respM.MessageIndex(), stageBefore)
	assert.Same(t, hostinfo, hm.mainHostMap.QueryVpnAddr(peer))
	assert.Equal(t, allowedVia.UdpAddr, hostinfo.GetRemote())
}

// newPendingResponderFixture builds a responder HandshakeManager with a pending responder registered
// via registerPendingResponder (mirroring a 3-message pattern waiting for its completing message),
// along with the initiator's msg1 that completes respM in continueAsResponder.
func newPendingResponderFixture(t *testing.T) (
	hm *HandshakeManager,
	conn *fragRecordingConn,
	hh *HandshakeHostInfo,
	msg1 []byte,
	msg2 []byte,
	peer netip.Addr,
) {
	t.Helper()
	ca, _, caKey, _ := ct.NewTestCaCert(cert.Version2, cert.Curve_CURVE25519, time.Time{}, time.Time{}, nil, nil, nil)
	pool := ct.NewTestCAPool(ca)
	certState := func(name, network string) *CertState {
		c, _, keyPEM, _ := ct.NewTestCert(cert.Version2, cert.Curve_CURVE25519, ca, caKey, name, time.Time{}, time.Time{},
			[]netip.Prefix{netip.MustParsePrefix(network)}, nil, nil)
		key, _, parsedCurve, err := cert.UnmarshalPrivateKeyFromPEM(keyPEM)
		require.NoError(t, err)
		cs, err := newCertState(cert.Version2, nil, c, false, parsedCurve, key, "aes")
		require.NoError(t, err)
		return cs
	}

	responderCS := certState("responder", "10.0.0.1/24")
	initiatorCS := certState("initiator", "10.0.0.2/24")
	verifier := func(c cert.Certificate) (*cert.CachedCertificate, error) {
		return pool.VerifyCertificate(time.Now(), c)
	}

	initM, err := handshake.NewMachine(cert.Version2, initiatorCS.GetCredential, verifier,
		func() (uint32, error) { return 1111, nil }, true, header.HandshakeIXPSK0)
	require.NoError(t, err)
	msg1, err = initM.Initiate(nil)
	require.NoError(t, err)

	respM, err := handshake.NewMachine(cert.Version2, responderCS.GetCredential, verifier,
		func() (uint32, error) { return 2222, nil }, false, header.HandshakeIXPSK0)
	require.NoError(t, err)

	hm, conn = newFragTestManager(t)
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

	peer = netip.MustParseAddr("10.0.0.2")
	msg1Body := append([]byte(nil), msg1[header.Len:]...)
	msg2 = testMsg2(500, 7)

	hostinfo := &HostInfo{
		localIndexId:  2222,
		remoteIndexId: 1111,
		vpnAddrs:      []netip.Addr{peer},
		remotes:       hm.lightHouse.QueryCache([]netip.Addr{peer}),
		msg1Digest:    sha256.Sum256(msg1Body),
	}
	hostinfo.setHandshakePackets(msg1Body, msg2)
	hh = &HandshakeHostInfo{
		hostinfo:  hostinfo,
		machine:   respM,
		startTime: time.Now(),
	}
	_, err = hm.registerPendingResponder(hh)
	require.NoError(t, err)
	return hm, conn, hh, msg1, msg2, peer
}

// TestThreeMessageResponderDropsPacketsKeepsDigest verifies that a pending multi-message responder:
//   - keeps msg1/msg2 only on the pending HandshakeHostInfo while waiting for completion
//   - drops full msg1 and msg2 once completed
//   - still recognizes late duplicate msg1s via the 32-byte msg1Digest without resending msg2
func TestThreeMessageResponderDropsPacketsKeepsDigest(t *testing.T) {
	hm, conn, hh, msg1, msg2, peer := newPendingResponderFixture(t)
	via := ViaSender{UdpAddr: netip.MustParseAddrPort("192.0.2.1:4242")}
	msg1Digest := sha256.Sum256(msg1[header.Len:])

	var h1 header.H
	require.NoError(t, h1.Parse(msg1))

	// While waiting for completion, responder is indexed in hm.indexes and both secondary maps,
	// and HostInfo holds handshakePackets alongside msg1Digest.
	require.Len(t, hm.indexes, 1)
	require.Len(t, hm.pendingRespondersByMsg1, 1)
	require.Len(t, hm.pendingRespondersByRemote, 1)
	require.NotNil(t, hh.hostinfo.handshakePackets.Load(), "pending 3-message HostInfo should hold handshakePackets")
	assert.Equal(t, msg1Digest, hh.hostinfo.msg1Digest)
	assert.Nil(t, hm.mainHostMap.QueryVpnAddr(peer))

	// A duplicate msg1 while pending resends cached msg2 via O(1) lookup.
	hm.HandleIncoming(via, msg1, &h1)
	sent := conn.take()
	require.Len(t, sent, 1, "duplicate msg1 while pending should resend cached msg2")
	assert.Equal(t, msg2, sent[0])

	// Completing the pending responder installs the tunnel and clears all pending maps.
	hm.continueAsResponder(via, hh, msg1, false)
	_ = conn.take() // TestReply

	assert.Empty(t, hm.indexes)
	assert.Empty(t, hm.pendingRespondersByMsg1)
	assert.Empty(t, hm.pendingRespondersByRemote)

	tunnel := hm.mainHostMap.QueryVpnAddr(peer)
	require.NotNil(t, tunnel)
	assert.Nil(t, tunnel.handshakePackets.Load(), "completed 3-message tunnel must clear handshakePackets")
	assert.Equal(t, msg1Digest, tunnel.msg1Digest)

	// Late duplicate msg1 (unfragmented) is recognized via digest and dropped without resending msg2.
	ans, ok := hm.alreadyAnswered(peer, msg1[header.Len:], msg1Digest)
	require.True(t, ok)
	assert.Same(t, tunnel, ans.hostinfo)
	assert.Nil(t, ans.msg2)
	assert.False(t, ans.pending)

	hm.HandleIncoming(via, msg1, &h1)
	assert.Empty(t, conn.take(), "late duplicate msg1 after 3-message completion must not resend msg2")
	assert.Empty(t, hm.indexes)
	assert.Same(t, tunnel, hm.mainHostMap.QueryVpnAddr(peer))

	// Late duplicate msg1 (fragmented) also does not resend msg2 or create a duplicate tunnel.
	sender, err := fragment.NewSender(msg1, 1111)
	require.NoError(t, err)
	fragNow, fragLater, err := sender.Attempt(fragment.DefaultRepair(sender.Layout().K))
	require.NoError(t, err)
	for _, p := range append(fragNow, fragLater...) {
		var fh header.H
		require.NoError(t, fh.Parse(p))
		hm.HandleIncoming(via, p, &fh)
	}
	assert.Empty(t, conn.take(), "late fragmented duplicate msg1 after 3-message completion must not resend msg2")
	assert.Empty(t, hm.indexes)
	assert.Same(t, tunnel, hm.mainHostMap.QueryVpnAddr(peer))

	// CheckAndComplete also recognizes the duplicate via msg1Digest.
	dup := &HostInfo{
		localIndexId:  9999,
		remoteIndexId: 1111,
		vpnAddrs:      []netip.Addr{peer},
		msg1Digest:    msg1Digest,
	}
	existing, err := hm.CheckAndComplete(dup, hm.f)
	require.ErrorIs(t, err, ErrAlreadySeen)
	assert.Same(t, tunnel, existing)
}

// TestPendingResponderSecondaryIndexLookup verifies O(1) lookup by msg1 digest and remoteIndexId
// (including remoteIndexId collisions) and cleanup on DeleteHostInfo and expirePendingResponders.
func TestPendingResponderSecondaryIndexLookup(t *testing.T) {
	hm, _ := newFragTestManager(t)
	peerA := netip.MustParseAddr("10.0.0.2")
	peerB := netip.MustParseAddr("10.0.0.3")
	const sharedRemoteIdx uint32 = 4242

	msg1A := make([]byte, 2000)
	msg1B := make([]byte, 2000)
	for i := range msg1A {
		msg1A[i] = byte(i + 1)
		msg1B[i] = byte(i + 99)
	}
	digestA := sha256.Sum256(msg1A)
	digestB := sha256.Sum256(msg1B)
	msg2A := testMsg2(400, 11)
	msg2B := testMsg2(400, 22)

	makePending := func(localIdx uint32, peer netip.Addr, msg1, msg2 []byte, digest [32]byte) *HandshakeHostInfo {
		hi := &HostInfo{
			localIndexId:  localIdx,
			remoteIndexId: sharedRemoteIdx,
			vpnAddrs:      []netip.Addr{peer},
			msg1Digest:    digest,
		}
		hi.setHandshakePackets(msg1, msg2)
		return &HandshakeHostInfo{
			hostinfo:  hi,
			machine:   testMachine(t, false),
			startTime: time.Now(),
		}
	}

	hhA := makePending(101, peerA, msg1A, msg2A, digestA)
	hhB := makePending(102, peerB, msg1B, msg2B, digestB)

	_, err := hm.registerPendingResponder(hhA)
	require.NoError(t, err)
	_, err = hm.registerPendingResponder(hhB)
	require.NoError(t, err)

	assert.Len(t, hm.pendingRespondersByMsg1, 2)
	assert.Len(t, hm.pendingRespondersByRemote[sharedRemoteIdx], 2)

	// Duplicate registration returns ErrAlreadySeen with the existing pending responder.
	dupA := makePending(103, peerA, msg1A, msg2A, digestA)
	ans, err := hm.registerPendingResponder(dupA)
	require.ErrorIs(t, err, ErrAlreadySeen)
	assert.Same(t, hhA.hostinfo, ans.hostinfo)
	assert.True(t, ans.pending)
	assert.Equal(t, msg2A, ans.msg2)

	// alreadyAnswered finds each by digest.
	gotA, ok := hm.alreadyAnswered(peerA, msg1A, digestA)
	require.True(t, ok)
	assert.Same(t, hhA.hostinfo, gotA.hostinfo)
	assert.True(t, gotA.pending)

	gotB, ok := hm.alreadyAnswered(peerB, msg1B, digestB)
	require.True(t, ok)
	assert.Same(t, hhB.hostinfo, gotB.hostinfo)
	assert.True(t, gotB.pending)

	// answeredMsg1 matches fragments for both colliding remoteIndexIds outside hm.RLock.
	checkFrag := func(msg1 []byte, want *HostInfo) {
		t.Helper()
		s, err := fragment.NewSender(testMsg1(msg1), sharedRemoteIdx)
		require.NoError(t, err)
		pkts, _, err := s.Attempt(0)
		require.NoError(t, err)
		fh, sym, err := fragment.Parse(pkts[0][header.Len:])
		require.NoError(t, err)
		ans, ok := hm.answeredMsg1(fh, sym)
		require.True(t, ok)
		assert.Same(t, want, ans.hostinfo)
		assert.True(t, ans.pending)
	}
	checkFrag(msg1A, hhA.hostinfo)
	checkFrag(msg1B, hhB.hostinfo)

	// Deleting hhA removes only hhA; hhB remains indexed and findable.
	hm.DeleteHostInfo(hhA.hostinfo)
	assert.Len(t, hm.pendingRespondersByMsg1, 1)
	assert.Len(t, hm.pendingRespondersByRemote[sharedRemoteIdx], 1)
	_, ok = hm.alreadyAnswered(peerA, msg1A, digestA)
	assert.False(t, ok)
	checkFrag(msg1B, hhB.hostinfo)

	// Expiring pending responders cleans up all maps.
	hm.expirePendingResponders(time.Now().Add(time.Hour))
	assert.Empty(t, hm.indexes)
	assert.Empty(t, hm.pendingRespondersByMsg1)
	assert.Empty(t, hm.pendingRespondersByRemote)
}

// TestConcurrentMsg1RepeatAndMsg3CompletionRace exercises concurrent msg1 repeats (both unfragmented
// and fragmented), control-plane pending-hostmap iteration, and responder completion under -race.
func TestConcurrentMsg1RepeatAndMsg3CompletionRace(t *testing.T) {
	via := ViaSender{UdpAddr: netip.MustParseAddrPort("192.0.2.1:4242")}

	for range 25 {
		hm, _, hh, msg1, _, peer := newPendingResponderFixture(t)

		// Pre-build a set of msg1 fragments for concurrent answerRepeat / answeredMsg1 calls.
		sender, err := fragment.NewSender(msg1, 1111)
		require.NoError(t, err)
		fragNow, fragLater, err := sender.Attempt(fragment.DefaultRepair(sender.Layout().K))
		require.NoError(t, err)
		msg1Frags := append(fragNow, fragLater...)

		start := make(chan struct{})
		var wg sync.WaitGroup
		wg.Add(4)

		// Goroutine 1: complete the pending responder (writes hostinfo.ConnectionState under hh.Lock).
		go func() {
			defer wg.Done()
			<-start
			hm.continueAsResponder(via, hh, msg1, false)
		}()

		// Goroutine 2: hammer unfragmented msg1 repeats (alreadyAnswered -> answerAlreadySeen).
		go func() {
			defer wg.Done()
			<-start
			for range 10 {
				var h header.H
				_ = h.Parse(msg1)
				hm.HandleIncoming(via, msg1, &h)
			}
		}()

		// Goroutine 3: hammer fragmented msg1 repeats (answerRepeat -> answeredMsg1 -> answerAlreadySeen).
		go func() {
			defer wg.Done()
			<-start
			for range 5 {
				for _, p := range msg1Frags {
					var h header.H
					_ = h.Parse(p)
					hm.HandleIncoming(via, p, &h)
				}
			}
		}()

		// Goroutine 4: concurrently inspect pending hostmap via ForEachIndex / ForEachVpnAddr.
		go func() {
			defer wg.Done()
			<-start
			for range 10 {
				_ = listHostMapIndexes(hm)
				_ = listHostMapHosts(hm)
			}
		}()

		close(start)
		wg.Wait()

		require.NotNil(t, hm.mainHostMap.QueryVpnAddr(peer))
		assert.Empty(t, hm.indexes)
		assert.Empty(t, hm.pendingRespondersByMsg1)
		assert.Empty(t, hm.pendingRespondersByRemote)
	}
}

// TestPendingResponderExpiryExtendedOnResendAndMetric verifies that resending msg2 via
// answerAlreadySeen extends a pending responder's expiry deadline, and that expiring a
// pending responder increments handshake_manager.pending_responder.expired.
func TestPendingResponderExpiryExtendedOnResendAndMetric(t *testing.T) {
	hm, conn, hh, msg1, msg2, _ := newPendingResponderFixture(t)
	via := ViaSender{UdpAddr: netip.MustParseAddrPort("192.0.2.1:4242")}

	var h1 header.H
	require.NoError(t, h1.Parse(msg1))

	expiredCounter := metrics.GetOrRegisterCounter("handshake_manager.pending_responder.expired", nil)
	beforeExpired := expiredCounter.Count()

	// Pull the pending responder's deadline closer to now to simulate elapsed time
	// before the initiator's msg1 repeat arrives.
	timeout := hsTimeout(hm.config.retries, hm.config.tryInterval)
	oldDeadline := time.Now().Add(timeout / 4)
	hh.expiresAt.Store(oldDeadline.UnixNano())

	// Receiving a duplicate msg1 triggers answerAlreadySeen -> resend msg2 -> extendExpiry.
	hm.HandleIncoming(via, msg1, &h1)
	sent := conn.take()
	require.Len(t, sent, 1)
	assert.Equal(t, msg2, sent[0])

	newDeadlineNano := hh.expiresAt.Load()
	assert.Greater(t, newDeadlineNano, oldDeadline.UnixNano(), "resending msg2 must push pending responder expiry forward")

	// Advancing just past the old deadline must NOT expire the responder.
	hm.expirePendingResponders(oldDeadline.Add(time.Millisecond))
	assert.Same(t, hh, hm.queryIndex(hh.hostinfo.localIndexId))
	assert.Equal(t, beforeExpired, expiredCounter.Count())

	// Advancing past the extended deadline expires the responder and increments the metric.
	hm.expirePendingResponders(time.Unix(0, newDeadlineNano).Add(time.Millisecond))
	assert.Nil(t, hm.queryIndex(hh.hostinfo.localIndexId))
	assert.Empty(t, hm.pendingRespondersByMsg1)
	assert.Empty(t, hm.pendingRespondersByRemote)
	assert.Equal(t, beforeExpired+1, expiredCounter.Count())
}

// TestUnfragmentedRepeatFastPathSkipsCrypto verifies that a repeated unfragmented msg1
// hits the pendingRespondersByMsg1 fast-path before machine.ProcessPacket / cert verification
// and resends cached msg2 without creating a new responder.
func TestUnfragmentedRepeatFastPathSkipsCrypto(t *testing.T) {
	hm, conn, hh, msg1, msg2, _ := newPendingResponderFixture(t)
	via := ViaSender{UdpAddr: netip.MustParseAddrPort("192.0.2.1:4242")}

	// Simulate handshakes.fragment: never where msg1 repeats arrive unfragmented.
	neverCfg := fragmentConfig{mode: fragmentNever}
	hm.frag.Store(&neverCfg)

	// Replace the CA pool with an empty one: if beginHandshake ran machine.ProcessPacket,
	// cert verification would fail and no msg2 would be sent.
	hm.f.pki.caPool.Store(cert.NewCAPool())

	var h1 header.H
	require.NoError(t, h1.Parse(msg1))

	hm.HandleIncoming(via, msg1, &h1)
	sent := conn.take()
	require.Len(t, sent, 1, "fast-path must resend cached msg2 without running ProcessPacket/cert verify")
	assert.Equal(t, msg2, sent[0])
	assert.Len(t, hm.indexes, 1)
	assert.Same(t, hh, hm.queryIndex(hh.hostinfo.localIndexId))

	// A different msg1 misses the fast-path, hits ProcessPacket with the empty CA pool, and is dropped.
	otherMsg1 := append([]byte(nil), msg1...)
	otherMsg1[len(otherMsg1)-1] ^= 0xff
	var hOther header.H
	require.NoError(t, hOther.Parse(otherMsg1))
	hm.HandleIncoming(via, otherMsg1, &hOther)
	assert.Empty(t, conn.take())
	assert.Len(t, hm.indexes, 1)
}
