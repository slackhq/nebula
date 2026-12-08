//go:build !fips140v1.0

package nebula

import (
	"crypto/mlkem"
	"encoding/binary"
	"net/netip"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/slackhq/nebula/cert"
	"github.com/slackhq/nebula/cert_test"
	"github.com/slackhq/nebula/config"
	"github.com/slackhq/nebula/handshake"
	"github.com/slackhq/nebula/handshake/fragment"
	"github.com/slackhq/nebula/header"
	"github.com/slackhq/nebula/test"
	"github.com/slackhq/nebula/udp"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// newHybridPeers makes a hybrid CA and the cert states of two nodes it signed.
func newHybridPeers(t *testing.T) (ca cert.Certificate, responder, initiator *CertState) {
	t.Helper()
	ca, _, caKey, _ := cert_test.NewTestCaCert(cert.Version2, cert.Curve_Ed25519_MLKEM768_MLDSA65, time.Time{}, time.Time{}, nil, nil, nil)
	mk := func(name, network string) *CertState {
		c, _, keyPEM, _ := cert_test.NewTestCert(cert.Version2, cert.Curve_Ed25519_MLKEM768_MLDSA65, ca, caKey, name, time.Time{}, time.Time{}, []netip.Prefix{netip.MustParsePrefix(network)}, nil, nil)
		key, _, curve, err := cert.UnmarshalPrivateKeyFromPEM(keyPEM)
		require.NoError(t, err)
		cs, err := newCertState(cert.Version2, nil, c, false, curve, key, "aes")
		require.NoError(t, err)
		return cs
	}
	return ca, mk("responder", "10.0.0.1/24"), mk("initiator", "10.0.0.2/24")
}

// newHybridTestManager is newFragTestManager for a responder on the hybrid curve that trusts ca.
func newHybridTestManager(t *testing.T, ca cert.Certificate, cs *CertState) (*HandshakeManager, *fragRecordingConn) {
	t.Helper()
	hm, conn := newFragTestManager(t)
	hm.f.pki.cs.Store(cs)
	pool := cert.NewCAPool()
	require.NoError(t, pool.AddCA(ca))
	hm.f.pki.caPool.Store(pool)
	hm.f.lightHouse = hm.lightHouse
	hm.f.hostMap = hm.mainHostMap
	hm.f.myVpnAddrsTable = cs.myVpnAddrsTable
	hm.f.myVpnNetworksTable = cs.myVpnNetworksTable
	// A completing responder confirms over the new tunnel, which records its traffic.
	conf := config.NewC(test.NewLogger())
	cm, err := newConnectionManagerFromConfig(test.NewLogger(), conf, hm.mainHostMap, NewPunchyFromConfig(test.NewLogger(), conf, nil))
	require.NoError(t, err)
	hm.f.connectionManager = cm
	hm.f.connectionManager.intf = hm.f
	hm.f.writers = []udp.Conn{conn}
	return hm, conn
}

// hybridMsg1 is a msg1 from the initiator's hybrid Machine, and the Machine.
func hybridMsg1(t *testing.T, ca cert.Certificate, initiator *CertState) ([]byte, *handshake.Machine) {
	t.Helper()
	pool := cert.NewCAPool()
	require.NoError(t, pool.AddCA(ca))
	m, err := handshake.NewMachine(cert.Version2, initiator.GetCredential,
		func(c cert.Certificate) (*cert.CachedCertificate, error) {
			return pool.VerifyCertificate(time.Now(), c)
		},
		func() (uint32, error) { return 777, nil }, true, header.HandshakeIXHybrid)
	require.NoError(t, err)
	msg1, err := m.Initiate(nil)
	require.NoError(t, err)
	return msg1, m
}

// responderFragIDs returns the FragIDs of the msg2 fragments among pkts, and how many there were.
func responderFragIDs(t *testing.T, pkts [][]byte) (map[uint32]int, int) {
	t.Helper()
	ids := map[uint32]int{}
	n := 0
	for _, p := range pkts {
		var h header.H
		require.NoError(t, h.Parse(p))
		if h.Subtype != header.HandshakeIXHybridFragmented || h.MessageCounter != 2 {
			continue
		}
		fh, _, err := fragment.Parse(p[header.Len:])
		require.NoError(t, err)
		ids[fh.FragID]++
		n++
	}
	return ids, n
}

// decodeMsg2 reassembles the msg2 among pkts into the packet the initiator's Machine reads.
func decodeMsg2(t *testing.T, pkts [][]byte) []byte {
	t.Helper()
	var a *fragment.Assembly
	var h header.H
	for _, p := range pkts {
		require.NoError(t, h.Parse(p))
		if h.MessageCounter != 2 {
			continue
		}
		fh, sym, err := fragment.Parse(p[header.Len:])
		require.NoError(t, err)
		if a == nil {
			a, err = fragment.NewAssembly(fh)
			require.NoError(t, err)
		}
		ready, err := a.Add(fh, sym)
		require.NoError(t, err)
		if ready {
			pkt, err := a.Decode(make([]byte, header.Len))
			require.NoError(t, err)
			return reassembled(&h, pkt)
		}
	}
	t.Fatal("msg2 never completed")
	return nil
}

func pendingResponders(hm *HandshakeManager) int {
	hm.RLock()
	defer hm.RUnlock()
	n := 0
	for _, hh := range hm.indexes {
		if !hh.machine.Initiator() {
			n++
		}
	}
	return n
}

func pendingIndexes(hm *HandshakeManager) int {
	hm.RLock()
	defer hm.RUnlock()
	return len(hm.indexes)
}

// A repeat of a hybrid msg1 while its responder waits for msg3 gets msg2 again, from the same responder, rather than
// starting a second handshake under a second index.
func TestHybridRepeatWhilePending(t *testing.T) {
	ca, responder, initiator := newHybridPeers(t)
	hm, conn := newHybridTestManager(t, ca, responder)
	via := ViaSender{UdpAddr: netip.MustParseAddrPort("192.0.2.2:4242")}
	msg1, _ := hybridMsg1(t, ca, initiator)
	var h header.H
	require.NoError(t, h.Parse(msg1))
	in := inboundInfo{fragmented: true, validated: true}

	hm.beginHandshake(via, msg1, &h, in)
	require.Equal(t, 1, pendingResponders(hm))
	require.Equal(t, 1, pendingIndexes(hm))
	first, n := responderFragIDs(t, conn.take())
	require.Len(t, first, 1)
	assert.Equal(t, 7+3, n, "msg2 went out")

	hm.beginHandshake(via, msg1, &h, in)
	assert.Equal(t, 1, pendingResponders(hm), "no second pending responder")
	assert.Equal(t, 1, pendingIndexes(hm), "no second index")
	again, n := responderFragIDs(t, conn.take())
	assert.Positive(t, n, "msg2 resent")
	assert.Len(t, again, 1)
	for id := range again {
		assert.Contains(t, first, id, "by the same responder")
	}
}

// A pending handshake reads the message its role expects next, whatever the unauthenticated counter claims: the real
// msg3 labelled as msg2 still reaches a pending responder by the responder's path, which checks it, completes the
// tunnel and confirms it.
func TestHybridMsg3WrongCounter(t *testing.T) {
	ca, responder, initiator := newHybridPeers(t)
	hm, conn := newHybridTestManager(t, ca, responder)
	via := ViaSender{UdpAddr: netip.MustParseAddrPort("192.0.2.2:4242")}
	msg1, im := hybridMsg1(t, ca, initiator)
	var h header.H
	require.NoError(t, h.Parse(msg1))

	hm.beginHandshake(via, msg1, &h, inboundInfo{fragmented: true, validated: true})
	msg3, res, err := im.ProcessPacket(nil, decodeMsg2(t, conn.take()))
	require.NoError(t, err)
	require.Nil(t, res)

	as2 := append([]byte(nil), msg3...)
	binary.BigEndian.PutUint64(as2[8:16], 2)
	s, err := fragment.NewSender(as2, 777)
	require.NoError(t, err)
	pkts, later, err := s.Attempt(0)
	require.NoError(t, err)
	for _, p := range append(pkts, later...) {
		var ph header.H
		require.NoError(t, ph.Parse(p))
		hm.HandleIncoming(via, p, &ph)
	}

	assert.Zero(t, pendingResponders(hm), "msg3 labelled as msg2 completes the responder")
	hostinfo := hm.mainHostMap.QueryVpnAddr(netip.MustParseAddr("10.0.0.2"))
	require.NotNil(t, hostinfo, "the tunnel is up")
	assert.False(t, hostinfo.ConnectionState.initiator, "as the responder")
	sent := conn.take()
	require.NotEmpty(t, sent, "and the responder answers with msg4")
	_, initRes, err := im.ProcessPacket(nil, sent[0])
	require.NoError(t, err)
	require.NotNil(t, initRes, "msg4 completes the initiator")
}

// A repeat of a hybrid msg1 whose tunnel is already up starts no pending responder: the initiator has its tunnel.
func TestHybridRepeatAfterComplete(t *testing.T) {
	ca, responder, initiator := newHybridPeers(t)
	hm, conn := newHybridTestManager(t, ca, responder)
	via := ViaSender{UdpAddr: netip.MustParseAddrPort("192.0.2.2:4242")}
	msg1, im := hybridMsg1(t, ca, initiator)
	var h header.H
	require.NoError(t, h.Parse(msg1))
	in := inboundInfo{fragmented: true, validated: true}

	hm.beginHandshake(via, msg1, &h, in)
	msg2 := decodeMsg2(t, conn.take())
	msg3, res, err := im.ProcessPacket(nil, msg2)
	require.NoError(t, err)
	require.Nil(t, res, "the initiator waits for msg4")

	s, err := fragment.NewSender(msg3, 777)
	require.NoError(t, err)
	pkts, later, err := s.Attempt(0)
	require.NoError(t, err)
	for _, p := range append(pkts, later...) {
		var ph header.H
		require.NoError(t, ph.Parse(p))
		hm.HandleIncoming(via, p, &ph)
	}
	require.Zero(t, pendingResponders(hm), "msg3 completed the responder")
	require.NotNil(t, hm.mainHostMap.QueryVpnAddr(netip.MustParseAddr("10.0.0.2")), "the tunnel is up")
	conn.take()

	hm.beginHandshake(via, msg1, &h, in)
	assert.Zero(t, pendingResponders(hm), "a repeat after completion starts nothing")
	assert.Zero(t, pendingIndexes(hm))
	_, n := responderFragIDs(t, conn.take())
	assert.Positive(t, n, "the cached msg2 is resent, as for a classical repeat")
}

// A repeat answered by a pending responder, reassembled or recognised fragment by fragment, is held to the remote
// allow list for the initiator's vpn addresses. It never moves the remote, which msg3 sets, nor tests the tunnel,
// which does not exist yet and would start a handshake of our own.
func TestHybridRepeatChecksPeer(t *testing.T) {
	ca, responder, initiator := newHybridPeers(t)
	hm, conn := newHybridTestManager(t, ca, responder)
	direct := ViaSender{UdpAddr: netip.MustParseAddrPort("192.0.2.2:4242")}
	denied := ViaSender{UdpAddr: netip.MustParseAddrPort("198.51.100.2:4242")}
	lan := ViaSender{UdpAddr: netip.MustParseAddrPort("172.16.0.2:4242")}

	c := config.NewC(test.NewLogger())
	require.NoError(t, c.LoadString(`lighthouse: {remote_allow_ranges: {"10.0.0.2/32": {"198.51.100.0/24": false}}}`))
	ral, err := NewRemoteAllowListFromConfig(c, "lighthouse.remote_allow_list", "lighthouse.remote_allow_ranges")
	require.NoError(t, err)
	hm.lightHouse.remoteAllowList.Store(ral)
	preferred := []netip.Prefix{netip.MustParsePrefix("172.16.0.0/12")}
	hm.mainHostMap.preferredRanges.Store(&preferred)

	msg1, _ := hybridMsg1(t, ca, initiator)
	var h header.H
	require.NoError(t, h.Parse(msg1))
	in := inboundInfo{fragmented: true, validated: true}
	hm.beginHandshake(direct, msg1, &h, in)
	require.Equal(t, 1, pendingResponders(hm))
	require.NotEmpty(t, conn.take())
	var pending *HostInfo
	for _, hh := range hm.indexes {
		pending = hh.hostinfo
	}

	hm.beginHandshake(denied, msg1, &h, in)
	assert.Empty(t, conn.take(), "a reassembled repeat from a denied address gets no answer")

	s, err := fragment.NewSender(msg1, 777)
	require.NoError(t, err)
	retry := func(via ViaSender) int {
		data, later, err := s.Attempt(fragment.DefaultRepair(s.Layout().K))
		require.NoError(t, err)
		for _, p := range append(data, later...) {
			var ph header.H
			require.NoError(t, ph.Parse(p))
			hm.HandleIncoming(via, p, &ph)
		}
		return len(conn.take())
	}
	assert.Zero(t, retry(denied), "nor does a recognised one")
	assert.Zero(t, hm.fragTable.Len(), "which is not reassembled either")

	assert.Positive(t, retry(lan))
	assert.Equal(t, direct.UdpAddr, pending.GetRemote(), "a pending responder's remote waits for msg3")
	hm.RLock()
	assert.Empty(t, hm.vpnIps, "no handshake of our own was started")
	hm.RUnlock()
	assert.Equal(t, 1, pendingResponders(hm))
	assert.Equal(t, 1, pendingIndexes(hm))
}

// A node answers msg1s for its own curve only, fragmented or whole.
func TestHybridAnswersPattern(t *testing.T) {
	ca, responder, _ := newHybridPeers(t)
	via := ViaSender{UdpAddr: netip.MustParseAddrPort("192.0.2.1:4242")}

	hybrid, _ := newHybridTestManager(t, ca, responder)
	assert.True(t, hybrid.answersPattern(via, header.HandshakeIXHybrid))
	assert.True(t, hybrid.answersPattern(via, header.HandshakeIXHybridFragmented))
	assert.False(t, hybrid.answersPattern(via, header.HandshakeIXPSK0))
	assert.False(t, hybrid.answersPattern(via, header.HandshakeIXPSK0Fragmented))

	classical, _ := newFragTestManager(t)
	assert.True(t, classical.answersPattern(via, header.HandshakeIXPSK0))
	assert.True(t, classical.answersPattern(via, header.HandshakeIXPSK0Fragmented))
	assert.False(t, classical.answersPattern(via, header.HandshakeIXHybrid))
	assert.False(t, classical.answersPattern(via, header.HandshakeIXHybridFragmented))

	// A classical node drops a hybrid msg1 fragment before it reaches the table, a hybrid node a classical one.
	p, h := hybridMsg1Fragment(t, 7)
	classical.HandleIncoming(via, p, h)
	assert.Zero(t, classical.fragTable.Len())
	p, h = msg1Fragment(t, 8, nil)
	hybrid.HandleIncoming(via, p, h)
	assert.Zero(t, hybrid.fragTable.Len())

	// Hybrid fragments reach the table on a hybrid node, unless handshakes.fragment is never, as for any pattern.
	p, h = hybridMsg1Fragment(t, 9)
	hybrid.HandleIncoming(via, p, h)
	assert.Equal(t, 1, hybrid.fragTable.Len())
	hybrid.frag.Store(&fragmentConfig{mode: fragmentNever})
	p, h = hybridMsg1Fragment(t, 10)
	hybrid.HandleIncoming(via, p, h)
	assert.Equal(t, 1, hybrid.fragTable.Len(), "never drops hybrid fragments too")

	// A hybrid msg1 that is one packet is read as one; this one is not a message and starts nothing.
	single := header.Encode(make([]byte, header.Len, header.Len+100), header.Version, header.Handshake, header.HandshakeIXHybrid, 0, 1)
	single = append(single, make([]byte, 100)...)
	var sh header.H
	require.NoError(t, sh.Parse(single))
	hybrid.HandleIncoming(via, single, &sh)
	assert.Equal(t, 1, hybrid.fragTable.Len())
	assert.Zero(t, pendingResponders(hybrid))
}

// hybridMsg1Fragment builds the first fragment of a hybrid msg1.
func hybridMsg1Fragment(t *testing.T, fragID uint32) ([]byte, *header.H) {
	t.Helper()
	pkt := header.Encode(make([]byte, header.Len, header.Len+2000), header.Version, header.Handshake, header.HandshakeIXHybrid, 0, 1)
	s, err := fragment.NewSender(append(pkt, make([]byte, 2000)...), fragID)
	require.NoError(t, err)
	pkts, _, err := s.Attempt(0)
	require.NoError(t, err)
	var h header.H
	require.NoError(t, h.Parse(pkts[0]))
	return pkts[0], &h
}

// A hybrid node initiates ix_hybrid. Its msg1 is too big for one packet, so it travels as fragments unless
// handshakes.fragment is never, as any message that size does.
func TestHybridInitiates(t *testing.T) {
	ca, responder, _ := newHybridPeers(t)
	hm, _ := newHybridTestManager(t, ca, responder)
	newAttempt := func() *HandshakeHostInfo {
		hh := &HandshakeHostInfo{hostinfo: &HostInfo{vpnAddrs: []netip.Addr{netip.MustParseAddr("10.0.0.2")}}}
		require.True(t, hm.buildInitialPacket(hh))
		assert.Equal(t, header.HandshakeIXHybrid, hh.machine.Subtype())
		return hh
	}

	hh := newAttempt()
	require.NotNil(t, hh.outbound.sender, "msg1 travels as fragments")
	now, later, err := hh.outbound.packets()
	require.NoError(t, err)
	for _, p := range append(now, later...) {
		var h header.H
		require.NoError(t, h.Parse(p))
		assert.Equal(t, header.HandshakeIXHybridFragmented, h.Subtype)
		assert.LessOrEqual(t, len(p), fragment.MaxPacketLen)
	}

	hm.frag.Store(&fragmentConfig{mode: fragmentNever})
	hh = newAttempt()
	require.Nil(t, hh.outbound.sender, "never sends msg1 as one packet")
	now, later, err = hh.outbound.packets()
	require.NoError(t, err)
	require.Len(t, now, 1)
	assert.Empty(t, later)
	var h header.H
	require.NoError(t, h.Parse(now[0]))
	assert.Equal(t, header.HandshakeIXHybrid, h.Subtype)
	assert.Greater(t, len(now[0]), fragment.MaxPacketLen)
}

// Fragments of a hybrid msg1 the responder already answered are recognised and counted, never reassembled, both while
// it waits for msg3 and once the tunnel is up: the repair trailing the copy that completed msg1 draws nothing, and every
// retry is answered on each path it comes by.
func TestHybridRepeatFragments(t *testing.T) {
	ca, responder, initiator := newHybridPeers(t)
	hm, conn := newHybridTestManager(t, ca, responder)
	direct := ViaSender{UdpAddr: netip.MustParseAddrPort("192.0.2.2:4242")}
	other := ViaSender{UdpAddr: netip.MustParseAddrPort("198.51.100.2:4242")}
	msg1, im := hybridMsg1(t, ca, initiator)

	s, err := fragment.NewSender(msg1, 777)
	require.NoError(t, err)
	k := s.Layout().K
	repair := fragment.DefaultRepair(k)
	attempt := func() [][]byte {
		data, later, err := s.Attempt(repair)
		require.NoError(t, err)
		return append(data, later...)
	}
	// feed sends pkts by via and returns how many of them drew msg2.
	feed := func(via ViaSender, pkts [][]byte) (answers int, msg2 [][]byte) {
		for _, p := range pkts {
			var h header.H
			require.NoError(t, h.Parse(p))
			hm.HandleIncoming(via, p, &h)
			if sent := conn.take(); len(sent) > 0 {
				answers++
				msg2 = append(msg2, sent...)
			}
		}
		return answers, msg2
	}

	// The first copy: its K data fragments complete msg1 and draw msg2, its repair trails and draws nothing.
	first := attempt()
	answers, sent := feed(direct, first[:k])
	require.Equal(t, 1, answers)
	require.Equal(t, 1, pendingResponders(hm))
	answers, _ = feed(direct, first[k:])
	assert.Zero(t, answers, "trailing repair is not a retry")
	assert.Zero(t, hm.fragTable.Len(), "nor reassembled")

	// msg2 was lost: each retry is answered once, on each path, by the same pending responder.
	// A copy is counted as K fragments and a retry sends K+repair, so the surplus carries into the next count and about
	// repair of every K retries are answered twice: never fewer than once.
	const retries = 9
	totals := map[string]int{}
	for range retries {
		for name, via := range map[string]ViaSender{"direct": direct, "other": other} {
			answers, _ = feed(via, attempt())
			assert.GreaterOrEqual(t, answers, 1, name)
			assert.LessOrEqual(t, answers, 2, name)
			totals[name] += answers
		}
	}
	assert.Equal(t, (repair+retries*(k+repair))/k, totals["direct"], "the first copy's repair counts toward the first retry")
	assert.Equal(t, retries*(k+repair)/k, totals["other"])
	assert.Zero(t, hm.fragTable.Len())
	assert.Equal(t, 1, pendingResponders(hm), "no second handshake")
	assert.Equal(t, 1, pendingIndexes(hm))

	// msg3 completes the tunnel; a retry still in flight is answered from it, the same way.
	msg3, res, err := im.ProcessPacket(nil, decodeMsg2(t, sent))
	require.NoError(t, err)
	require.Nil(t, res)
	s3, err := fragment.NewSender(msg3, 777)
	require.NoError(t, err)
	pkts, later, err := s3.Attempt(0)
	require.NoError(t, err)
	feed(direct, append(pkts, later...))
	require.Zero(t, pendingResponders(hm), "msg3 completed the responder")
	require.NotNil(t, hm.mainHostMap.QueryVpnAddr(netip.MustParseAddr("10.0.0.2")))

	answers, _ = feed(direct, attempt())
	assert.GreaterOrEqual(t, answers, 1)
	assert.LessOrEqual(t, answers, 2)
	assert.Zero(t, hm.fragTable.Len())
	assert.Zero(t, pendingIndexes(hm), "a repeat after completion starts nothing")
}

// TestHybridForgedMsg2 simulates an active attacker who broke X25519 DH
// (holds the responder's certificate and X25519 private key, but lacks its static ML-KEM private key) and forges msg2.
// The initiator sends msg3, holds queued application packets, never replaces or poisons an existing healthy tunnel,
// rejects forged msg4 packets, and times out cleanly.
func TestHybridForgedMsg2(t *testing.T) {
	ca, _, caKey, _ := cert_test.NewTestCaCert(cert.Version2, cert.Curve_Ed25519_MLKEM768_MLDSA65, time.Time{}, time.Time{}, nil, nil, nil)
	mkPeer := func(name, network string) (*CertState, cert.Certificate, []byte) {
		c, _, keyPEM, _ := cert_test.NewTestCert(cert.Version2, cert.Curve_Ed25519_MLKEM768_MLDSA65, ca, caKey, name, time.Time{}, time.Time{}, []netip.Prefix{netip.MustParsePrefix(network)}, nil, nil)
		key, _, curve, err := cert.UnmarshalPrivateKeyFromPEM(keyPEM)
		require.NoError(t, err)
		cs, err := newCertState(cert.Version2, nil, c, false, curve, key, "aes")
		require.NoError(t, err)
		return cs, c, key
	}

	_, respCert, respPriv := mkPeer("responder", "10.0.0.1/24")
	initCS, _, _ := mkPeer("initiator", "10.0.0.2/24")

	fakeDK, err := mlkem.GenerateKey768()
	require.NoError(t, err)
	scalar, _, err := cert.SplitHybridPrivateKey(cert.Curve_Ed25519_MLKEM768_MLDSA65, respPriv)
	require.NoError(t, err)
	forgedPriv := append(fakeDK.Bytes(), scalar...)
	ncs, err := newCipherSuite(cert.Curve_Ed25519_MLKEM768_MLDSA65, false, "aes", false)
	require.NoError(t, err)
	respHSBytes, err := respCert.MarshalForHandshakes()
	require.NoError(t, err)
	attackerCred, err := handshake.NewCredential(respCert, respHSBytes, forgedPriv, ncs)
	require.NoError(t, err)

	pool := cert.NewCAPool()
	require.NoError(t, pool.AddCA(ca))
	verifier := func(c cert.Certificate) (*cert.CachedCertificate, error) {
		return pool.VerifyCertificate(time.Now(), c)
	}

	respAddr := netip.MustParseAddr("10.0.0.1")
	via := ViaSender{UdpAddr: netip.MustParseAddrPort("192.0.2.1:4242")}

	forgedMsg2For := func(t *testing.T, msg1 []byte) ([]byte, *handshake.Machine) {
		t.Helper()
		attackerM, err := handshake.NewMachine(
			cert.Version2, func(cert.Version) *handshake.Credential { return attackerCred }, verifier,
			func() (uint32, error) { return 4242, nil }, false, header.HandshakeIXHybrid,
		)
		require.NoError(t, err)
		msg2, res, err := attackerM.ProcessPacket(nil, msg1)
		require.NoError(t, err)
		require.Nil(t, res)
		return msg2, attackerM
	}

	t.Run("initial handshake holds queued packets and times out cleanly", func(t *testing.T) {
		hm, conn := newHybridTestManager(t, ca, initCS)
		hm.frag.Store(&fragmentConfig{mode: fragmentNever})

		flushed := 0
		hm.StartHandshake(respAddr, func(hh *HandshakeHostInfo) {
			hh.packetStore = append(hh.packetStore, &cachedPacket{
				messageType: header.Message,
				packet:      []byte("secret app payload"),
				callback: func(_ header.MessageType, _ header.MessageSubType, _ *HostInfo, _, _, _ []byte) {
					flushed++
				},
			})
		})
		hh := hm.queryVpnIp(respAddr)
		require.NotNil(t, hh)
		require.True(t, hm.buildInitialPacket(hh))

		msg2, attackerM := forgedMsg2For(t, hh.outbound.msg)
		hm.continueAsInitiator(via, hh, msg2, false)

		assert.Equal(t, phaseAwaitingPeer, hh.phase())
		assert.Equal(t, 1, testCountTimerWheelEntries(hm.OutboundHandshakeTimer))
		assert.Zero(t, flushed, "queued packets must not flush on forged msg2")
		assert.Nil(t, hm.mainHostMap.QueryVpnAddr(respAddr), "unconfirmed tunnel must not enter mainHostMap")
		assert.Same(t, hh, hm.queryVpnIp(respAddr))
		assert.Same(t, hh, hm.queryIndex(hh.hostinfo.localIndexId))

		sent := conn.take()
		require.Len(t, sent, 1, "only msg3 was sent")
		_, res, err := attackerM.ProcessPacket(nil, sent[0])
		require.Error(t, err)
		require.Nil(t, res)

		// Forged msg4 fails AEAD decryption and does not promote or flush.
		forgedMsg4 := header.Encode(make([]byte, header.Len+16), header.Version, header.Handshake, header.HandshakeIXHybrid, hh.hostinfo.localIndexId, 4)
		var h4 header.H
		require.NoError(t, h4.Parse(forgedMsg4))
		hm.HandleIncoming(via, forgedMsg4, &h4)
		assert.Zero(t, flushed)
		assert.Nil(t, hm.mainHostMap.QueryVpnAddr(respAddr))

		hh.counter = hm.config.retries
		hm.handleOutbound(outboundRetry{vpnAddr: respAddr, attempt: hh.attempt}, false)
		assert.Zero(t, flushed)
		assert.Nil(t, hm.queryVpnIp(respAddr))
		assert.Nil(t, hm.queryIndex(hh.hostinfo.localIndexId))
		assert.Nil(t, hm.mainHostMap.QueryVpnAddr(respAddr))
	})

	t.Run("rekey with forged msg2 preserves existing healthy tunnel and timestamp", func(t *testing.T) {
		hm, _ := newHybridTestManager(t, ca, initCS)
		hm.frag.Store(&fragmentConfig{mode: fragmentNever})
		require.True(t, hm.ecmpGateways.isUp(respAddr))

		const origTimestamp uint64 = 12345
		existing := &HostInfo{
			vpnAddrs:          []netip.Addr{respAddr},
			localIndexId:      555,
			remoteIndexId:     666,
			lastHandshakeTime: origTimestamp,
			remotes:           hm.lightHouse.QueryCache([]netip.Addr{respAddr}),
			ConnectionState:   &ConnectionState{window: NewBits(ReplayWindow)},
		}
		hm.mainHostMap.Lock()
		hm.mainHostMap.unlockedAddHostInfo(existing, hm.f)
		hm.mainHostMap.Unlock()

		hm.StartHandshake(respAddr, nil)
		hh := hm.queryVpnIp(respAddr)
		require.NotNil(t, hh)
		require.True(t, hm.buildInitialPacket(hh))

		msg2, _ := forgedMsg2For(t, hh.outbound.msg)
		hm.continueAsInitiator(via, hh, msg2, false)

		assert.Equal(t, phaseAwaitingPeer, hh.phase())
		assert.Same(t, existing, hm.mainHostMap.QueryVpnAddr(respAddr))
		assert.Equal(t, origTimestamp, hm.mainHostMap.QueryVpnAddr(respAddr).lastHandshakeTime)
		assert.Nil(t, hm.mainHostMap.QueryIndex(hh.hostinfo.localIndexId))

		hi, ready := hm.GetOrHandshake(respAddr, nil)
		assert.True(t, ready)
		assert.Same(t, existing, hi)

		hh.counter = hm.config.retries
		hm.handleOutbound(outboundRetry{vpnAddr: respAddr, attempt: hh.attempt}, false)
		assert.Nil(t, hm.queryVpnIp(respAddr))
		assert.Nil(t, hm.queryIndex(hh.hostinfo.localIndexId))
		assert.Same(t, existing, hm.mainHostMap.QueryVpnAddr(respAddr))
		assert.True(t, hm.ecmpGateways.isUp(respAddr))
	})
}

type timedPacket struct {
	at   time.Time
	data []byte
}

type timedRecordingConn struct {
	udp.NoopConn
	ch chan timedPacket
}

func (c *timedRecordingConn) WriteTo(b []byte, _ netip.AddrPort) error {
	c.ch <- timedPacket{at: time.Now(), data: append([]byte(nil), b...)}
	return nil
}

// TestHybridResponderMsg4 verifies the responder's spaced msg4 schedule on ix_hybrid completion,
// skipping later copies when the initiator is heard or the tunnel is closed or replaced,
// answering repeated msg3 (unfragmented and fragmented) with cached msg4, and leaving ix_psk0 unchanged.
func TestHybridResponderMsg4(t *testing.T) {
	via := ViaSender{UdpAddr: netip.MustParseAddrPort("192.0.2.2:4242")}
	initAddr := netip.MustParseAddr("10.0.0.2")

	completeResponder := func(t *testing.T, repairDelay time.Duration) (*HandshakeManager, *timedRecordingConn, *HostInfo, *handshake.Machine, []byte, time.Time) {
		t.Helper()
		ca, responder, initiator := newHybridPeers(t)
		hm, conn := newHybridTestManager(t, ca, responder)
		hm.frag.Store(&fragmentConfig{mode: fragmentNever, repairDelay: repairDelay})

		msg1, im := hybridMsg1(t, ca, initiator)
		var h1 header.H
		require.NoError(t, h1.Parse(msg1))
		hm.beginHandshake(via, msg1, &h1, inboundInfo{validated: true})

		sentMsg2 := conn.take()
		require.Len(t, sentMsg2, 1)
		msg3, res, err := im.ProcessPacket(nil, sentMsg2[0])
		require.NoError(t, err)
		require.Nil(t, res)

		tconn := &timedRecordingConn{ch: make(chan timedPacket, 16)}
		hm.outside = tconn
		hm.f.outside = tconn
		hm.f.writers = []udp.Conn{tconn}

		var h3 header.H
		require.NoError(t, h3.Parse(msg3))
		hm.HandleIncoming(via, msg3, &h3)
		doneAt := time.Now()

		hi := hm.mainHostMap.QueryVpnAddr(initAddr)
		require.NotNil(t, hi, "responder tunnel must be live")
		return hm, tconn, hi, im, msg3, doneAt
	}

	assertMsg4Header := func(t *testing.T, pkt []byte) {
		t.Helper()
		var h header.H
		require.NoError(t, h.Parse(pkt))
		assert.Equal(t, header.Handshake, h.Type)
		assert.Equal(t, header.HandshakeIXHybrid, h.Subtype)
		assert.Equal(t, uint64(4), h.MessageCounter)
		assert.Equal(t, uint32(777), h.RemoteIndex)
	}

	completeInitiatorAndSend := func(t *testing.T, im *handshake.Machine, msg4 []byte, respHI *HostInfo) {
		t.Helper()
		out, res, err := im.ProcessPacket(nil, msg4)
		require.NoError(t, err)
		require.Nil(t, out)
		require.NotNil(t, res)
		initCS, err := newConnectionStateFromResult(res)
		require.NoError(t, err)

		c, ok := initCS.NextMessageCounter()
		require.True(t, ok)
		pkt := make([]byte, header.Len, header.Len+16+initCS.eKey.Overhead())
		header.Encode(pkt, header.Version, header.Test, header.TestReply, respHI.localIndexId, c)
		pkt, err = initCS.eKey.EncryptDanger(pkt, pkt, nil, c, make([]byte, 12))
		require.NoError(t, err)
		_, err = respHI.ConnectionState.Decrypt(test.NewLogger(), c, pkt, make([]byte, 12))
		require.NoError(t, err)
		require.True(t, respHI.ConnectionState.heardFromPeer(4))
	}

	drainFor := func(ch <-chan timedPacket, d time.Duration) []timedPacket {
		timer := time.NewTimer(d)
		defer timer.Stop()
		var got []timedPacket
		for {
			select {
			case p := <-ch:
				got = append(got, p)
			case <-timer.C:
				return got
			}
		}
	}

	t.Run("three copies sent on default schedule", func(t *testing.T) {
		t.Parallel()
		delay := defaultHandshakeConfig.fragment.repairDelay
		require.Equal(t, 10*time.Millisecond, delay)

		_, tconn, _, im, _, doneAt := completeResponder(t, delay)

		p1 := <-tconn.ch
		assert.False(t, p1.at.After(doneAt), "first copy sent synchronously during completion")
		assertMsg4Header(t, p1.data)

		var p2, p3 timedPacket
		select {
		case p2 = <-tconn.ch:
		case <-time.After(time.Second):
			t.Fatal("timed out waiting for second msg4")
		}
		assertMsg4Header(t, p2.data)
		assert.Equal(t, p1.data, p2.data)
		assert.GreaterOrEqual(t, p2.at.Sub(p1.at), delay)

		select {
		case p3 = <-tconn.ch:
		case <-time.After(time.Second):
			t.Fatal("timed out waiting for third msg4")
		}
		assertMsg4Header(t, p3.data)
		assert.Equal(t, p1.data, p3.data)
		assert.GreaterOrEqual(t, p3.at.Sub(p1.at), 3*delay)
		assert.GreaterOrEqual(t, p3.at.Sub(p2.at), 2*delay)

		assert.Empty(t, drainFor(tconn.ch, 4*delay), "no fourth copy should be sent")

		out, res, err := im.ProcessPacket(nil, p3.data)
		require.NoError(t, err)
		require.Nil(t, out)
		require.NotNil(t, res)
	})

	t.Run("repair_delay of 0 sends all three copies at once", func(t *testing.T) {
		t.Parallel()
		_, tconn, _, im, _, _ := completeResponder(t, 0)

		require.Len(t, tconn.ch, 3)
		p1 := <-tconn.ch
		p2 := <-tconn.ch
		p3 := <-tconn.ch
		assertMsg4Header(t, p1.data)
		assert.Equal(t, p1.data, p2.data)
		assert.Equal(t, p1.data, p3.data)
		assert.Empty(t, drainFor(tconn.ch, 30*time.Millisecond))

		_, res, err := im.ProcessPacket(nil, p1.data)
		require.NoError(t, err)
		require.NotNil(t, res)
	})

	t.Run("later copies skipped once initiator is heard before second copy", func(t *testing.T) {
		t.Parallel()
		const delay = 50 * time.Millisecond
		_, tconn, hi, im, _, doneAt := completeResponder(t, delay)

		p1 := <-tconn.ch
		assert.False(t, p1.at.After(doneAt))
		assertMsg4Header(t, p1.data)

		completeInitiatorAndSend(t, im, p1.data, hi)
		assert.Empty(t, drainFor(tconn.ch, 4*delay))
	})

	t.Run("third copy skipped once initiator is heard after second copy", func(t *testing.T) {
		t.Parallel()
		const delay = 50 * time.Millisecond
		_, tconn, hi, im, _, doneAt := completeResponder(t, delay)

		p1 := <-tconn.ch
		assert.False(t, p1.at.After(doneAt))
		assertMsg4Header(t, p1.data)

		var p2 timedPacket
		select {
		case p2 = <-tconn.ch:
		case <-time.After(time.Second):
			t.Fatal("timed out waiting for second msg4")
		}
		assertMsg4Header(t, p2.data)

		completeInitiatorAndSend(t, im, p2.data, hi)
		assert.Empty(t, drainFor(tconn.ch, 3*delay))
	})

	t.Run("later copies skipped after tunnel is closed", func(t *testing.T) {
		t.Parallel()
		const delay = 50 * time.Millisecond
		hm, tconn, hi, _, _, doneAt := completeResponder(t, delay)

		p1 := <-tconn.ch
		assert.False(t, p1.at.After(doneAt))
		hm.f.closeTunnel(hi)
		assert.Empty(t, drainFor(tconn.ch, 4*delay))
	})

	t.Run("later copies skipped after tunnel index is replaced", func(t *testing.T) {
		t.Parallel()
		const delay = 50 * time.Millisecond
		hm, tconn, hi, _, _, doneAt := completeResponder(t, delay)

		p1 := <-tconn.ch
		assert.False(t, p1.at.After(doneAt))

		hm.mainHostMap.Lock()
		hm.mainHostMap.Indexes[hi.localIndexId] = &HostInfo{localIndexId: hi.localIndexId}
		hm.mainHostMap.Unlock()

		assert.Empty(t, drainFor(tconn.ch, 4*delay))
	})

	t.Run("repeated msg3 resends cached msg4", func(t *testing.T) {
		t.Parallel()
		hm, tconn, hi, im, msg3, _ := completeResponder(t, 0)
		// Drain initial 3 copies.
		require.Len(t, tconn.ch, 3)
		wantMsg4 := (<-tconn.ch).data
		<-tconn.ch
		<-tconn.ch

		// Unfragmented repeat draws cached msg4.
		var h3 header.H
		require.NoError(t, h3.Parse(msg3))
		hm.HandleIncoming(via, msg3, &h3)
		require.Len(t, tconn.ch, 1)
		assert.Equal(t, wantMsg4, (<-tconn.ch).data)

		// Garbage unfragmented msg3 draws nothing.
		bad := append([]byte(nil), msg3...)
		bad[header.Len+5] ^= 1
		hm.HandleIncoming(via, bad, &h3)
		assert.Empty(t, tconn.ch)

		// Fragmented repeat: switch back to fragmentAuto. Trailing fragments arriving within
		// the cooldown window after msg4 was sent draw nothing.
		hm.frag.Store(&fragmentConfig{mode: fragmentAuto})
		s3, err := fragment.NewSender(msg3, 777)
		require.NoError(t, err)
		data, repair, err := s3.Attempt(fragment.DefaultRepair(s3.Layout().K))
		require.NoError(t, err)
		all := append(data, repair...)
		require.GreaterOrEqual(t, len(all), 2)
		for _, p := range all {
			var ph header.H
			require.NoError(t, ph.Parse(p))
			hm.HandleIncoming(via, p, &ph)
		}
		assert.Empty(t, tconn.ch, "trailing msg3 fragments within cooldown must draw nothing")

		// Age past the cooldown so a retry burst is eligible.
		hi.lastConfirmSentAt.Store(time.Now().Add(-2 * hm.confirmCooldown()).UnixNano())

		// A spoofed/garbage msg3 fragment draws nothing and does not reset the cooldown.
		badFrag := append([]byte(nil), all[0]...)
		badFrag[len(badFrag)-1] ^= 1
		var bh header.H
		require.NoError(t, bh.Parse(badFrag))
		hm.HandleIncoming(via, badFrag, &bh)
		assert.Empty(t, tconn.ch)

		// Once the cooldown has elapsed, a single matching fragment (e.g. a retry that lost
		// its other fragments) immediately draws one cached msg4, and the rest of the burst
		// is suppressed by the refreshed cooldown.
		var got []byte
		for i, p := range all {
			var ph header.H
			require.NoError(t, ph.Parse(p))
			hm.HandleIncoming(via, p, &ph)
			if i == 0 {
				require.Len(t, tconn.ch, 1, "first matching retry fragment must draw cached msg4")
				got = (<-tconn.ch).data
				assert.Equal(t, wantMsg4, got)
			} else {
				assert.Empty(t, tconn.ch, "remaining fragments in the same retry burst must draw nothing")
			}
		}

		// Once the initiator completes and sends traffic, repeated msg3 draws nothing even past cooldown.
		completeInitiatorAndSend(t, im, got, hi)
		hi.lastConfirmSentAt.Store(time.Now().Add(-2 * hm.confirmCooldown()).UnixNano())
		hm.HandleIncoming(via, msg3, &h3)
		var ph0 header.H
		require.NoError(t, ph0.Parse(all[0]))
		hm.HandleIncoming(via, all[0], &ph0)
		assert.Empty(t, tconn.ch, "repeated msg3 after initiator is heard draws nothing")
	})

	t.Run("ix_psk0 unchanged", func(t *testing.T) {
		t.Parallel()
		ca, _, caKey, _ := cert_test.NewTestCaCert(cert.Version2, cert.Curve_CURVE25519, time.Time{}, time.Time{}, nil, nil, nil)
		mk := func(name, network string) *CertState {
			c, _, keyPEM, _ := cert_test.NewTestCert(cert.Version2, cert.Curve_CURVE25519, ca, caKey, name, time.Time{}, time.Time{}, []netip.Prefix{netip.MustParsePrefix(network)}, nil, nil)
			key, _, curve, err := cert.UnmarshalPrivateKeyFromPEM(keyPEM)
			require.NoError(t, err)
			cs, err := newCertState(cert.Version2, nil, c, false, curve, key, "aes")
			require.NoError(t, err)
			return cs
		}
		respCS := mk("responder", "10.0.0.1/24")
		initCS := mk("initiator", "10.0.0.2/24")

		hm, conn := newHybridTestManager(t, ca, respCS)
		delay := defaultHandshakeConfig.fragment.repairDelay
		hm.frag.Store(&fragmentConfig{mode: fragmentAuto, repairDelay: delay})

		pool := cert.NewCAPool()
		require.NoError(t, pool.AddCA(ca))
		im, err := handshake.NewMachine(cert.Version2, initCS.GetCredential,
			func(c cert.Certificate) (*cert.CachedCertificate, error) {
				return pool.VerifyCertificate(time.Now(), c)
			},
			func() (uint32, error) { return 777, nil }, true, header.HandshakeIXPSK0)
		require.NoError(t, err)
		msg1, err := im.Initiate(nil)
		require.NoError(t, err)

		var h1 header.H
		require.NoError(t, h1.Parse(msg1))
		hm.beginHandshake(via, msg1, &h1, inboundInfo{validated: true})

		require.NotNil(t, hm.mainHostMap.QueryVpnAddr(initAddr), "ix_psk0 tunnel is up")
		sent := conn.take()
		require.Len(t, sent, 1, "ix_psk0 responder sends only msg2")
		var h2 header.H
		require.NoError(t, h2.Parse(sent[0]))
		assert.Equal(t, header.Handshake, h2.Type)
		assert.Equal(t, header.HandshakeIXPSK0, h2.Subtype)
		assert.Equal(t, uint64(2), h2.MessageCounter)

		time.Sleep(4 * delay)
		assert.Empty(t, conn.take(), "ix_psk0 schedules no extra copies or timers")
	})

	t.Run("fragment always sends three copies and respects confirmWanted", func(t *testing.T) {
		t.Parallel()

		decodeFragMsg4 := func(t *testing.T, pkt []byte) ([]byte, uint8) {
			t.Helper()
			var h header.H
			require.NoError(t, h.Parse(pkt))
			assert.Equal(t, header.Handshake, h.Type)
			assert.Equal(t, header.HandshakeIXHybridFragmented, h.Subtype)
			assert.Equal(t, uint64(4), h.MessageCounter)
			assert.Equal(t, uint32(777), h.RemoteIndex)

			fh, sym, err := fragment.Parse(pkt[header.Len:])
			require.NoError(t, err)
			a, err := fragment.NewAssembly(fh)
			require.NoError(t, err)
			ready, err := a.Add(fh, sym)
			require.NoError(t, err)
			require.True(t, ready)
			raw, err := a.Decode(make([]byte, header.Len))
			require.NoError(t, err)
			return reassembled(&h, raw), fh.Index
		}

		completeAlways := func(t *testing.T, repairDelay time.Duration) (*HandshakeManager, *timedRecordingConn, *HostInfo, *handshake.Machine, []byte, time.Time) {
			t.Helper()
			ca, responder, initiator := newHybridPeers(t)
			hm, conn := newHybridTestManager(t, ca, responder)
			hm.frag.Store(&fragmentConfig{mode: fragmentAlways, repairDelay: repairDelay})

			msg1, im := hybridMsg1(t, ca, initiator)
			var h1 header.H
			require.NoError(t, h1.Parse(msg1))
			hm.beginHandshake(via, msg1, &h1, inboundInfo{validated: true})

			msg2 := decodeMsg2(t, conn.take())
			msg3, res, err := im.ProcessPacket(nil, msg2)
			require.NoError(t, err)
			require.Nil(t, res)

			tconn := &timedRecordingConn{ch: make(chan timedPacket, 16)}
			hm.outside = tconn
			hm.f.outside = tconn
			hm.f.writers = []udp.Conn{tconn}

			var h3 header.H
			require.NoError(t, h3.Parse(msg3))
			hm.HandleIncoming(via, msg3, &h3)
			doneAt := time.Now()

			hi := hm.mainHostMap.QueryVpnAddr(initAddr)
			require.NotNil(t, hi, "responder tunnel must be live")
			return hm, tconn, hi, im, msg3, doneAt
		}

		t.Run("default schedule sends exactly 3 fragmented copies", func(t *testing.T) {
			t.Parallel()
			const delay = 20 * time.Millisecond
			_, tconn, _, im, _, doneAt := completeAlways(t, delay)

			p1 := <-tconn.ch
			assert.False(t, p1.at.After(doneAt))
			m1, idx1 := decodeFragMsg4(t, p1.data)

			var p2, p3 timedPacket
			select {
			case p2 = <-tconn.ch:
			case <-time.After(time.Second):
				t.Fatal("timed out waiting for second fragmented msg4")
			}
			m2, idx2 := decodeFragMsg4(t, p2.data)
			assert.Equal(t, m1, m2)
			assert.NotEqual(t, idx1, idx2)
			assert.GreaterOrEqual(t, p2.at.Sub(p1.at), delay)

			select {
			case p3 = <-tconn.ch:
			case <-time.After(time.Second):
				t.Fatal("timed out waiting for third fragmented msg4")
			}
			m3, idx3 := decodeFragMsg4(t, p3.data)
			assert.Equal(t, m1, m3)
			assert.NotEqual(t, idx2, idx3)
			assert.GreaterOrEqual(t, p3.at.Sub(p2.at), 2*delay)

			assert.Empty(t, drainFor(tconn.ch, 4*delay), "no extra repair or fourth copy should be sent")

			out, res, err := im.ProcessPacket(nil, m3)
			require.NoError(t, err)
			require.Nil(t, out)
			require.NotNil(t, res)
		})

		t.Run("no repair or followups once initiator is heard", func(t *testing.T) {
			t.Parallel()
			const delay = 50 * time.Millisecond
			_, tconn, hi, im, _, doneAt := completeAlways(t, delay)

			p1 := <-tconn.ch
			assert.False(t, p1.at.After(doneAt))
			m1, _ := decodeFragMsg4(t, p1.data)

			completeInitiatorAndSend(t, im, m1, hi)
			assert.Empty(t, drainFor(tconn.ch, 4*delay), "no follow-up or repair fragments may fire after initiator is heard")
		})

		t.Run("repair_delay 0 sends 3 copies and repeat msg3 sends 1", func(t *testing.T) {
			t.Parallel()
			hm, tconn, _, im, msg3, _ := completeAlways(t, 0)

			require.Len(t, tconn.ch, 3)
			m1, _ := decodeFragMsg4(t, (<-tconn.ch).data)
			m2, _ := decodeFragMsg4(t, (<-tconn.ch).data)
			m3, _ := decodeFragMsg4(t, (<-tconn.ch).data)
			assert.Equal(t, m1, m2)
			assert.Equal(t, m1, m3)
			assert.Empty(t, drainFor(tconn.ch, 30*time.Millisecond))

			var h3 header.H
			require.NoError(t, h3.Parse(msg3))
			hm.HandleIncoming(via, msg3, &h3)
			require.Len(t, tconn.ch, 1, "repeated msg3 sends exactly one fragmented msg4")
			m4, _ := decodeFragMsg4(t, (<-tconn.ch).data)
			assert.Equal(t, m1, m4)
			assert.Empty(t, drainFor(tconn.ch, 30*time.Millisecond))

			_, res, err := im.ProcessPacket(nil, m4)
			require.NoError(t, err)
			require.NotNil(t, res)
		})
	})
}

// TestHybridResponderConcurrentMsg1Lookup verifies that completing a pending responder on msg3
// does not race with concurrent msg1 repeat lookups reading HandshakePacket from hm.indexes.
func TestHybridResponderConcurrentMsg1Lookup(t *testing.T) {
	ca, responder, initiator := newHybridPeers(t)
	via := ViaSender{UdpAddr: netip.MustParseAddrPort("192.0.2.2:4242")}
	initAddr := netip.MustParseAddr("10.0.0.2")

	for range 20 {
		hm, conn := newHybridTestManager(t, ca, responder)
		hm.frag.Store(&fragmentConfig{mode: fragmentNever})

		msg1, im := hybridMsg1(t, ca, initiator)
		var h1 header.H
		require.NoError(t, h1.Parse(msg1))
		hm.beginHandshake(via, msg1, &h1, inboundInfo{validated: true})

		sentMsg2 := conn.take()
		require.Len(t, sentMsg2, 1)
		msg3, res, err := im.ProcessPacket(nil, sentMsg2[0])
		require.NoError(t, err)
		require.Nil(t, res)

		s1, err := fragment.NewSender(msg1, 777)
		require.NoError(t, err)
		frags, _, err := s1.Attempt(0)
		require.NoError(t, err)
		fh1, sym1, err := fragment.Parse(frags[0][header.Len:])
		require.NoError(t, err)

		var done atomic.Bool
		var wg sync.WaitGroup
		wg.Add(2)
		go func() {
			defer wg.Done()
			for !done.Load() {
				hm.alreadyAnswered(initAddr, msg1[header.Len:])
			}
		}()
		go func() {
			defer wg.Done()
			for !done.Load() {
				hm.answeredMsg1(fh1, sym1)
			}
		}()

		var h3 header.H
		require.NoError(t, h3.Parse(msg3))
		hm.HandleIncoming(via, msg3, &h3)
		done.Store(true)
		wg.Wait()

		require.NotNil(t, hm.mainHostMap.QueryVpnAddr(initAddr))
	}
}
