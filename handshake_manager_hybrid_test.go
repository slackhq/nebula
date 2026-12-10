//go:build !fips140v1.0

package nebula

import (
	"bytes"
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
	hm.f.relayManager = NewRelayManager(t.Context(), test.NewLogger(), hm.mainHostMap, conf)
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
		func() (uint32, error) { return 777, nil }, true, header.HandshakeIX1MLKEM)
	require.NoError(t, err)
	msg1, err := m.Initiate(nil)
	require.NoError(t, err)
	return msg1, m
}

// hybridMsg2 answers msg1 using responder's hybrid Machine and returns the raw msg2.
func hybridMsg2(t *testing.T, ca cert.Certificate, responder *CertState, msg1 []byte) []byte {
	t.Helper()
	pool := cert.NewCAPool()
	require.NoError(t, pool.AddCA(ca))
	rm, err := handshake.NewMachine(cert.Version2, responder.GetCredential,
		func(c cert.Certificate) (*cert.CachedCertificate, error) {
			return pool.VerifyCertificate(time.Now(), c)
		},
		func() (uint32, error) { return 888, nil }, false, header.HandshakeIX1MLKEM)
	require.NoError(t, err)
	msg2, res, err := rm.ProcessPacket(nil, msg1)
	require.NoError(t, err)
	require.Nil(t, res)
	return msg2
}

// responderFragIDs returns the FragIDs of the msg2 fragments among pkts, and how many there were.
func responderFragIDs(t *testing.T, pkts [][]byte) (map[uint32]int, int) {
	t.Helper()
	ids := map[uint32]int{}
	n := 0
	for _, p := range pkts {
		var h header.H
		require.NoError(t, h.Parse(p))
		if h.Subtype != header.HandshakeIX1MLKEMFragmented || h.MessageCounter != 2 {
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
	hm.kem.RLock()
	defer hm.kem.RUnlock()
	return len(hm.kem.respondersByIndex)
}

func pendingIndexes(hm *HandshakeManager) int {
	return hm.ix.pendingIndexesLen() + hm.kem.pendingIndexesLen()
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

	hm.kem.handleMsg1(via, msg1, &h, in)
	require.Equal(t, 1, pendingResponders(hm))
	require.Equal(t, 1, pendingIndexes(hm))
	first, n := responderFragIDs(t, conn.take())
	require.Len(t, first, 1)
	assert.Equal(t, 7+3, n, "msg2 went out")

	hm.kem.handleMsg1(via, msg1, &h, in)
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

	hm.kem.handleMsg1(via, msg1, &h, inboundInfo{fragmented: true, validated: true})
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

	hm.kem.handleMsg1(via, msg1, &h, in)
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

	hm.kem.handleMsg1(via, msg1, &h, in)
	assert.Zero(t, pendingResponders(hm), "a repeat after completion starts nothing")
	assert.Zero(t, pendingIndexes(hm))
	assert.Empty(t, conn.take(), "a stale msg1 after msg3 completion draws no msg2 resend")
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
	hm.kem.handleMsg1(direct, msg1, &h, in)
	require.Equal(t, 1, pendingResponders(hm))
	require.NotEmpty(t, conn.take())
	var pending *kemResponder
	for _, pr := range hm.kem.respondersByIndex {
		pending = pr
	}

	hm.kem.handleMsg1(denied, msg1, &h, in)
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
	assert.Zero(t, hm.kem.fragTable.Len(), "which is not reassembled either")

	assert.Positive(t, retry(lan))
	assert.Equal(t, direct.UdpAddr, pending.initialRemote, "a pending responder's remote waits for msg3")
	hm.kem.RLock()
	assert.Empty(t, hm.kem.outboundByVpn, "no handshake of our own was started")
	hm.kem.RUnlock()
	assert.Equal(t, 1, pendingResponders(hm))
	assert.Equal(t, 1, pendingIndexes(hm))
}

// A node answers msg1s for its own curve only, fragmented or whole.
func TestHybridAnswersPattern(t *testing.T) {
	ca, responder, _ := newHybridPeers(t)
	via := ViaSender{UdpAddr: netip.MustParseAddrPort("192.0.2.1:4242")}

	hybrid, _ := newHybridTestManager(t, ca, responder)
	assert.True(t, hybrid.answersPattern(via, header.HandshakeIX1MLKEM))
	assert.True(t, hybrid.answersPattern(via, header.HandshakeIX1MLKEMFragmented))
	assert.False(t, hybrid.answersPattern(via, header.HandshakeIXPSK0))
	assert.False(t, hybrid.answersPattern(via, header.HandshakeIXPSK0Fragmented))

	classical, _ := newFragTestManager(t)
	assert.True(t, classical.answersPattern(via, header.HandshakeIXPSK0))
	assert.True(t, classical.answersPattern(via, header.HandshakeIXPSK0Fragmented))
	assert.False(t, classical.answersPattern(via, header.HandshakeIX1MLKEM))
	assert.False(t, classical.answersPattern(via, header.HandshakeIX1MLKEMFragmented))

	// A classical node drops a hybrid msg1 fragment before it reaches the table, a hybrid node drops a classical msg1.
	p, h := hybridMsg1Fragment(t, 7)
	classical.HandleIncoming(via, p, h)
	assert.Zero(t, classical.kem.fragTable.Len())
	ixMsg1 := header.Encode(make([]byte, header.Len, header.Len+100), header.Version, header.Handshake, header.HandshakeIXPSK0, 0, 1)
	ixMsg1 = append(ixMsg1, make([]byte, 100)...)
	var ih header.H
	require.NoError(t, ih.Parse(ixMsg1))
	hybrid.HandleIncoming(via, ixMsg1, &ih)
	assert.Zero(t, hybrid.kem.fragTable.Len())

	// Hybrid fragments reach the table on a hybrid node, unless handshakes.fragment is never, as for any pattern.
	p, h = hybridMsg1Fragment(t, 9)
	hybrid.HandleIncoming(via, p, h)
	assert.Equal(t, 1, hybrid.kem.fragTable.Len())
	hybrid.kem.frag.Store(&fragmentConfig{mode: fragmentNever})
	p, h = hybridMsg1Fragment(t, 10)
	hybrid.HandleIncoming(via, p, h)
	assert.Equal(t, 1, hybrid.kem.fragTable.Len(), "never drops hybrid fragments too")

	// A hybrid msg1 that is one packet is read as one; this one is not a message and starts nothing.
	single := header.Encode(make([]byte, header.Len, header.Len+100), header.Version, header.Handshake, header.HandshakeIX1MLKEM, 0, 1)
	single = append(single, make([]byte, 100)...)
	var sh header.H
	require.NoError(t, sh.Parse(single))
	hybrid.HandleIncoming(via, single, &sh)
	assert.Equal(t, 1, hybrid.kem.fragTable.Len())
	assert.Zero(t, pendingResponders(hybrid))
}

// hybridMsg1Fragment builds the first fragment of a hybrid msg1.
func hybridMsg1Fragment(t *testing.T, fragID uint32) ([]byte, *header.H) {
	t.Helper()
	pkt := header.Encode(make([]byte, header.Len, header.Len+2000), header.Version, header.Handshake, header.HandshakeIX1MLKEM, 0, 1)
	s, err := fragment.NewSender(append(pkt, make([]byte, 2000)...), fragID)
	require.NoError(t, err)
	pkts, _, err := s.Attempt(0)
	require.NoError(t, err)
	var h header.H
	require.NoError(t, h.Parse(pkts[0]))
	return pkts[0], &h
}

// A hybrid node initiates ix1_mlkem. Its msg1 is too big for one packet, so it travels as fragments unless
// handshakes.fragment is never, as any message that size does.
func TestHybridInitiates(t *testing.T) {
	ca, responder, _ := newHybridPeers(t)
	hm, _ := newHybridTestManager(t, ca, responder)
	newAttempt := func() *kemOutbound {
		hh := &kemOutbound{HandshakeHostInfo: HandshakeHostInfo{hostinfo: &HostInfo{vpnAddrs: []netip.Addr{netip.MustParseAddr("10.0.0.2")}}}}
		require.True(t, hm.kem.buildMsg1(hh))
		assert.Equal(t, header.HandshakeIX1MLKEM, hh.machine.Subtype())
		return hh
	}

	hh := newAttempt()
	require.NotNil(t, hh.outbound.sender, "msg1 travels as fragments")
	now, later, err := hh.outbound.packets()
	require.NoError(t, err)
	for _, p := range append(now, later...) {
		var h header.H
		require.NoError(t, h.Parse(p))
		assert.Equal(t, header.HandshakeIX1MLKEMFragmented, h.Subtype)
		assert.LessOrEqual(t, len(p), fragment.MaxPacketLen)
	}

	hm.kem.frag.Store(&fragmentConfig{mode: fragmentNever})
	hh = newAttempt()
	require.Nil(t, hh.outbound.sender, "never sends msg1 as one packet")
	now, later, err = hh.outbound.packets()
	require.NoError(t, err)
	require.Len(t, now, 1)
	assert.Empty(t, later)
	var h header.H
	require.NoError(t, h.Parse(now[0]))
	assert.Equal(t, header.HandshakeIX1MLKEM, h.Subtype)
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
	assert.Zero(t, hm.kem.fragTable.Len(), "nor reassembled")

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
	assert.Zero(t, hm.kem.fragTable.Len())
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

	// msg3 completes the tunnel; a stale msg1 retry still in flight is dropped inside reassemble
	// before handleMsg1 runs any crypto and draws no msg2 resend.
	answers, _ = feed(direct, attempt())
	assert.Zero(t, answers)
	assert.Zero(t, pendingIndexes(hm), "a repeat after completion starts nothing")

	// Verify reassemble itself drops the replayed msg1 before handleMsg1 runs any crypto.
	var reassembledAny bool
	for _, p := range attempt() {
		var h header.H
		require.NoError(t, h.Parse(p))
		if _, _, ok := hm.kem.reassemble(direct, p, &h); ok {
			reassembledAny = true
		}
	}
	assert.False(t, reassembledAny, "replayed msg1 after msg3 completion must be dropped in reassemble before handleMsg1")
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
	forgedPriv := append(fakeDK.Bytes(), respPriv[mlkem.SeedSize:]...)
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
			func() (uint32, error) { return 4242, nil }, false, header.HandshakeIX1MLKEM,
		)
		require.NoError(t, err)
		msg2, res, err := attackerM.ProcessPacket(nil, msg1)
		require.NoError(t, err)
		require.Nil(t, res)
		return msg2, attackerM
	}

	t.Run("initial handshake holds queued packets and times out cleanly", func(t *testing.T) {
		hm, conn := newHybridTestManager(t, ca, initCS)
		hm.kem.frag.Store(&fragmentConfig{mode: fragmentNever})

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
		hh := hm.kem.queryOutboundByVpn(respAddr)
		require.NotNil(t, hh)
		require.True(t, hm.kem.buildMsg1(hh))

		msg2, _ := forgedMsg2For(t, hh.outbound.msg)
		hm.kem.handleInitiatorContinuation(via, hh, hh.hostinfo.localIndexId, msg2)

		// flynn/noise sends the static public key derived from forgedPriv in s, so the
		// initiator rejects the forged msg2 at cert verification without sending msg3 or flushing.
		assert.Zero(t, flushed, "queued packets must not flush on forged msg2")
		assert.Nil(t, hm.mainHostMap.QueryVpnAddr(respAddr), "forged msg2 must not enter mainHostMap")
		assert.Empty(t, conn.take(), "msg3 must not be sent after forged msg2")
		assert.Nil(t, hm.kem.queryOutboundByVpn(respAddr))
		assert.Nil(t, hm.kem.queryOutboundByIndex(hh.hostinfo.localIndexId))
	})

	t.Run("rekey with forged msg2 preserves existing healthy tunnel and timestamp", func(t *testing.T) {
		hm, _ := newHybridTestManager(t, ca, initCS)
		hm.kem.frag.Store(&fragmentConfig{mode: fragmentNever})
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
		hh := hm.kem.queryOutboundByVpn(respAddr)
		require.NotNil(t, hh)
		require.True(t, hm.kem.buildMsg1(hh))

		msg2, _ := forgedMsg2For(t, hh.outbound.msg)
		hm.kem.handleInitiatorContinuation(via, hh, hh.hostinfo.localIndexId, msg2)

		assert.Nil(t, hm.kem.queryOutboundByVpn(respAddr))
		assert.Nil(t, hm.kem.queryOutboundByIndex(hh.hostinfo.localIndexId))
		assert.Same(t, existing, hm.mainHostMap.QueryVpnAddr(respAddr))
		assert.Equal(t, origTimestamp, hm.mainHostMap.QueryVpnAddr(respAddr).lastHandshakeTime)
		assert.Nil(t, hm.mainHostMap.QueryIndex(hh.hostinfo.localIndexId))

		hi, ready := hm.GetOrHandshake(respAddr, nil)
		assert.True(t, ready)
		assert.Same(t, existing, hi)
		assert.True(t, hm.ecmpGateways.isUp(respAddr))
	})
}

// TestHybridResponderMsg4 verifies that a completed hybrid responder sends a single unfragmented
// msg4 regardless of fragment mode, answers repeated msg3 (unfragmented and fragmented) with
// cached msg4 until the initiator is heard on the tunnel, and leaves ix_psk0 unchanged.
func TestHybridResponderMsg4(t *testing.T) {
	via := ViaSender{UdpAddr: netip.MustParseAddrPort("192.0.2.2:4242")}
	initAddr := netip.MustParseAddr("10.0.0.2")

	completeResponder := func(t *testing.T, mode fragmentMode) (*HandshakeManager, *fragRecordingConn, *HostInfo, *handshake.Machine, []byte) {
		t.Helper()
		ca, responder, initiator := newHybridPeers(t)
		hm, conn := newHybridTestManager(t, ca, responder)
		hm.kem.frag.Store(&fragmentConfig{mode: mode, repairDelay: 20 * time.Millisecond})

		msg1, im := hybridMsg1(t, ca, initiator)
		var h1 header.H
		require.NoError(t, h1.Parse(msg1))
		hm.kem.handleMsg1(via, msg1, &h1, inboundInfo{validated: true})

		sentMsg2 := conn.take()
		var msg2 []byte
		if mode == fragmentNever {
			require.Len(t, sentMsg2, 1)
			msg2 = sentMsg2[0]
		} else {
			msg2 = decodeMsg2(t, sentMsg2)
		}
		msg3, res, err := im.ProcessPacket(nil, msg2)
		require.NoError(t, err)
		require.Nil(t, res)

		var h3 header.H
		require.NoError(t, h3.Parse(msg3))
		hm.HandleIncoming(via, msg3, &h3)

		hi := hm.mainHostMap.QueryVpnAddr(initAddr)
		require.NotNil(t, hi, "responder tunnel must be live")
		return hm, conn, hi, im, msg3
	}

	assertMsg4Header := func(t *testing.T, pkt []byte) {
		t.Helper()
		var h header.H
		require.NoError(t, h.Parse(pkt))
		assert.Equal(t, header.Handshake, h.Type)
		assert.Equal(t, header.HandshakeIX1MLKEM, h.Subtype)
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

	for _, mode := range []fragmentMode{fragmentNever, fragmentAuto, fragmentAlways} {
		t.Run("single unfragmented msg4 under "+mode.String(), func(t *testing.T) {
			t.Parallel()
			_, conn, _, im, _ := completeResponder(t, mode)

			sent := conn.take()
			require.Len(t, sent, 1, "responder sends exactly one msg4")
			assertMsg4Header(t, sent[0])

			time.Sleep(80 * time.Millisecond)
			assert.Empty(t, conn.take(), "no delayed msg4 follow-ups or repair fragments")

			out, res, err := im.ProcessPacket(nil, sent[0])
			require.NoError(t, err)
			require.Nil(t, out)
			require.NotNil(t, res)
		})
	}

	t.Run("repeated msg3 resends cached msg4", func(t *testing.T) {
		t.Parallel()
		hm, conn, hi, im, msg3 := completeResponder(t, fragmentNever)
		sent := conn.take()
		require.Len(t, sent, 1)
		wantMsg4 := sent[0]
		assertMsg4Header(t, wantMsg4)

		// Unfragmented repeat draws cached msg4.
		var h3 header.H
		require.NoError(t, h3.Parse(msg3))
		hm.HandleIncoming(via, msg3, &h3)
		sent = conn.take()
		require.Len(t, sent, 1)
		assert.Equal(t, wantMsg4, sent[0])

		// Garbage unfragmented msg3 draws nothing.
		bad := append([]byte(nil), msg3...)
		bad[header.Len+5] ^= 1
		hm.HandleIncoming(via, bad, &h3)
		assert.Empty(t, conn.take())

		// Fragmented repeat: switch back to fragmentAuto. Every K matching fragments draws cached msg4.
		hm.kem.frag.Store(&fragmentConfig{mode: fragmentAuto})
		s3, err := fragment.NewSender(msg3, 777)
		require.NoError(t, err)
		k := s3.Layout().K
		data, repair, err := s3.Attempt(fragment.DefaultRepair(k))
		require.NoError(t, err)
		all := append(data, repair...)
		require.GreaterOrEqual(t, len(all), k)

		// A spoofed/garbage msg3 fragment draws nothing.
		badFrag := append([]byte(nil), all[0]...)
		badFrag[len(badFrag)-1] ^= 1
		var bh header.H
		require.NoError(t, bh.Parse(badFrag))
		hm.HandleIncoming(via, badFrag, &bh)
		assert.Empty(t, conn.take())

		// K matching fragments draw one cached msg4.
		var got []byte
		for _, p := range data {
			var ph header.H
			require.NoError(t, ph.Parse(p))
			hm.HandleIncoming(via, p, &ph)
		}
		sent = conn.take()
		require.Len(t, sent, 1, "K matching msg3 fragments must draw cached msg4")
		got = sent[0]
		assert.Equal(t, wantMsg4, got)

		// Once the initiator completes and sends traffic, repeated msg3 (whole or fragmented) draws nothing.
		completeInitiatorAndSend(t, im, got, hi)
		hm.HandleIncoming(via, msg3, &h3)
		for _, p := range data {
			var ph header.H
			require.NoError(t, ph.Parse(p))
			hm.HandleIncoming(via, p, &ph)
		}
		assert.Empty(t, conn.take(), "repeated msg3 after initiator is heard draws nothing")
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
		hm.ix.beginHandshake(via, msg1, &h1)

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
}

// TestHybridResponderConcurrentMsg1Lookup verifies that completing a pending responder on msg3
// does not race with concurrent msg1 repeat lookups reading HandshakePacket from hm.indexes.
func TestHybridResponderConcurrentMsg1Lookup(t *testing.T) {
	ca, responder, initiator := newHybridPeers(t)
	via := ViaSender{UdpAddr: netip.MustParseAddrPort("192.0.2.2:4242")}
	initAddr := netip.MustParseAddr("10.0.0.2")

	for range 20 {
		hm, conn := newHybridTestManager(t, ca, responder)
		hm.kem.frag.Store(&fragmentConfig{mode: fragmentNever})

		msg1, im := hybridMsg1(t, ca, initiator)
		var h1 header.H
		require.NoError(t, h1.Parse(msg1))
		hm.kem.handleMsg1(via, msg1, &h1, inboundInfo{validated: true})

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
				hm.kem.RLock()
				for _, pr := range hm.kem.respondersByInitiator[777] {
					if bytes.Equal(pr.msg1, msg1[header.Len:]) {
						assert.Equal(t, uint64(2), handshakeStage(pr.msg2), "msg1 repeat must always snapshot msg2, never msg4")
					}
				}
				hm.kem.RUnlock()
			}
		}()
		go func() {
			defer wg.Done()
			for !done.Load() {
				hm.kem.RLock()
				for _, pr := range hm.kem.respondersByInitiator[fh1.FragID] {
					if fragment.Matches(pr.msg1, fh1, sym1) {
						assert.Equal(t, uint64(2), handshakeStage(pr.msg2), "msg1 fragment repeat must always snapshot msg2, never msg4")
					}
				}
				hm.kem.RUnlock()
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

// TestHybridMsg1DoesNotPoisonRemoteList verifies that an unauthenticated hybrid msg1 does not
// call LearnRemote or create/mutate entries in the shared lighthouse RemoteList before msg3
// proves possession of the peer's static key.
func TestHybridMsg1DoesNotPoisonRemoteList(t *testing.T) {
	ca, responder, initiator := newHybridPeers(t)
	hm, conn := newHybridTestManager(t, ca, responder)
	hm.kem.frag.Store(&fragmentConfig{mode: fragmentNever})

	initAddr := netip.MustParseAddr("10.0.0.2")
	realRemote := netip.MustParseAddrPort("192.0.2.10:4242")
	attackerRemote := netip.MustParseAddrPort("198.51.100.99:4242")

	// Pre-populate the lighthouse cache with the peer's real learned remote.
	rl := hm.lightHouse.QueryCache([]netip.Addr{initAddr})
	rl.LearnRemote(initAddr, realRemote)
	require.Equal(t, []netip.AddrPort{realRemote}, rl.CopyAddrs(nil))

	// Deliver an unauthenticated msg1 from attackerRemote claiming initAddr.
	msg1, im := hybridMsg1(t, ca, initiator)
	var h1 header.H
	require.NoError(t, h1.Parse(msg1))
	hm.kem.handleMsg1(ViaSender{UdpAddr: attackerRemote}, msg1, &h1, inboundInfo{validated: true})

	require.Equal(t, 1, pendingResponders(hm))
	assert.Equal(t, []netip.AddrPort{realRemote}, rl.CopyAddrs(nil), "unauthenticated msg1 must not poison learned remotes")

	// Complete the handshake with an authenticated msg3 from a new real path; only now should
	// the remote be learned on the shared RemoteList.
	sentMsg2 := conn.take()
	require.Len(t, sentMsg2, 1)
	msg3, res, err := im.ProcessPacket(nil, sentMsg2[0])
	require.NoError(t, err)
	require.Nil(t, res)

	newRealRemote := netip.MustParseAddrPort("192.0.2.20:4242")
	var h3 header.H
	require.NoError(t, h3.Parse(msg3))
	hm.HandleIncoming(ViaSender{UdpAddr: newRealRemote}, msg3, &h3)

	require.NotNil(t, hm.mainHostMap.QueryVpnAddr(initAddr))
	assert.Contains(t, rl.CopyAddrs(nil), newRealRemote, "authenticated msg3 should learn the peer's remote")
	assert.NotContains(t, rl.CopyAddrs(nil), attackerRemote, "unauthenticated msg1 remote must never enter RemoteList")
}

// TestHybridUnauthenticatedMsg2DoesNotBlockRemote verifies that an unauthenticated IX1+MLKEM
// msg2 carrying a wrong peer's cert or this node's own cert never permanently blocks via on the
// shared RemoteList and never drops queued packets: instead it restarts the handshake with via
// ignored only for that attempt.
func TestHybridUnauthenticatedMsg2DoesNotBlockRemote(t *testing.T) {
	ca, otherCS, initCS := newHybridPeers(t)
	respAddr := netip.MustParseAddr("10.0.0.3")
	peerVia := ViaSender{UdpAddr: netip.MustParseAddrPort("192.0.2.1:4242")}
	altVia := ViaSender{UdpAddr: netip.MustParseAddrPort("192.0.2.2:4242")}

	for _, tc := range []struct {
		name        string
		responderCS *CertState
	}{
		{"wrong host cert", otherCS},
		{"self cert", initCS},
	} {
		t.Run(tc.name, func(t *testing.T) {
			hm, conn := newHybridTestManager(t, ca, initCS)
			hm.kem.frag.Store(&fragmentConfig{mode: fragmentNever})

			rl := hm.lightHouse.QueryCache([]netip.Addr{respAddr})
			rl.LearnRemote(respAddr, peerVia.UdpAddr)
			rl.LearnRemote(netip.MustParseAddr("10.0.0.254"), altVia.UdpAddr)

			hm.StartHandshake(respAddr, func(hh *HandshakeHostInfo) {
				hh.packetStore = append(hh.packetStore, &cachedPacket{packet: []byte("queued")})
			})
			origHH := hm.kem.queryOutboundByVpn(respAddr)
			require.NotNil(t, origHH)
			require.True(t, hm.kem.buildMsg1(origHH))
			origAttempt := origHH.attempt
			origIdx := origHH.hostinfo.localIndexId
			origOutbound := origHH.outbound
			// Simulate an in-progress msg2 fragment slot from another responder; resetOutbound must clear it.
			feedMsg2(t, origHH, msg2Fragments(t, make([]byte, 3000), 1001)[0])
			nSlots, _ := slotsUsed(origHH)
			require.Equal(t, 1, nSlots)

			msg2 := hybridMsg2(t, ca, tc.responderCS, origHH.outbound.msg)
			hm.kem.handleInitiatorContinuation(peerVia, origHH, origIdx, msg2)

			newHH := hm.kem.queryOutboundByVpn(respAddr)
			require.NotNil(t, newHH, "handshake must reset instead of dropping queued traffic")
			require.Same(t, origHH, newHH, "reset happens in place on the same outbound struct")
			assert.NotEqual(t, origAttempt, newHH.attempt, "attempt ID must advance on reset")
			assert.Zero(t, newHH.hostinfo.localIndexId, "old local index must be cleared")
			assert.Nil(t, newHH.machine, "old handshake machine must be cleared")
			assert.Nil(t, newHH.outbound, "old outbound message must be cleared")
			assert.True(t, origOutbound.replaced.Load(), "delayed repairs for old msg1 must be cancelled")
			assert.Nil(t, hm.kem.queryOutboundByIndex(origIdx), "old index must be removed from outboundByIndex")
			assert.False(t, hm.hasPendingIndex(origIdx), "old index must be removed from pendingIndexes")
			nSlots, _ = slotsUsed(newHH)
			assert.Zero(t, nSlots, "fragment slots must be cleared on reset")
			assert.Len(t, newHH.packetStore, 1, "queued packets must be preserved across reset")
			assert.Contains(t, newHH.ignoredRemotes, peerVia.UdpAddr, "offending remote ignored for reset attempt")
			assert.Empty(t, rl.CopyBlockedRemotes(), "shared RemoteList must not permanently block remote on unauthenticated msg2")

			// Broadcasting on the restarted attempt skips peerVia and still sends to altVia.
			conn.take()
			hm.kem.handleOutbound(outboundRetry{vpnAddr: respAddr, attempt: newHH.attempt}, false)
			sentAddrs := conn.takeAddrs()
			assert.NotContains(t, sentAddrs, peerVia.UdpAddr)
			assert.Contains(t, sentAddrs, altVia.UdpAddr)

			// Once the restarted attempt ends, a new handshake starts clean and can reach peerVia again.
			hm.DeleteHostInfo(newHH.hostinfo)
			hm.StartHandshake(respAddr, nil)
			freshHH := hm.kem.queryOutboundByVpn(respAddr)
			require.NotNil(t, freshHH)
			assert.Empty(t, freshHH.ignoredRemotes)
			hm.kem.handleOutbound(outboundRetry{vpnAddr: respAddr, attempt: freshHH.attempt}, false)
			sentAddrs = conn.takeAddrs()
			assert.Contains(t, sentAddrs, peerVia.UdpAddr, "peerVia must not remain blocked after attempt ends")
		})
	}
}

// TestHybridUnauthenticatedMsg2BoundedRestarts verifies that repeated wrong-host msg2s
// (from varying spoofed UDP addresses or via a relay) carry the attempt's retry budget
// across restarts and time out cleanly at hm.config.retries instead of looping forever.
func TestHybridUnauthenticatedMsg2BoundedRestarts(t *testing.T) {
	ca, otherCS, initCS := newHybridPeers(t)
	respAddr := netip.MustParseAddr("10.0.0.3")

	for _, relayed := range []bool{false, true} {
		name := "varying direct remotes"
		if relayed {
			name = "relayed wrong responder"
		}
		t.Run(name, func(t *testing.T) {
			hm, _ := newHybridTestManager(t, ca, initCS)
			hm.kem.frag.Store(&fragmentConfig{mode: fragmentNever})
			hm.config.retries = 3

			rl := hm.lightHouse.QueryCache([]netip.Addr{respAddr})
			rl.LearnRemote(respAddr, netip.MustParseAddrPort("192.0.2.1:4242"))

			hm.StartHandshake(respAddr, nil)
			timedOutBefore := hm.metricTimedOut.Count()

			for i := int64(1); i <= hm.config.retries; i++ {
				hh := hm.kem.queryOutboundByVpn(respAddr)
				require.NotNil(t, hh, "attempt %d should still be pending", i)
				hm.kem.handleOutbound(outboundRetry{vpnAddr: respAddr, attempt: hh.attempt}, false)
				require.Equal(t, i, hh.counter)

				via := ViaSender{UdpAddr: netip.AddrPortFrom(netip.MustParseAddr("192.0.2.10"), uint16(4000+i))}
				if relayed {
					via = ViaSender{IsRelayed: true}
				}
				hm.kem.handleInitiatorContinuation(via, hh, hh.hostinfo.localIndexId, hybridMsg2(t, ca, otherCS, hh.outbound.msg))

				if i < hm.config.retries {
					nextHH := hm.kem.queryOutboundByVpn(respAddr)
					require.NotNil(t, nextHH, "should restart before retry budget is exhausted")
					assert.Equal(t, i, nextHH.counter, "counter must carry across restarts")
					if !relayed {
						assert.Len(t, nextHH.ignoredRemotes, int(i))
					}
				}
			}

			assert.Nil(t, hm.kem.queryOutboundByVpn(respAddr), "handshake must time out once retry budget is exhausted")
			assert.Zero(t, pendingIndexes(hm))
			assert.Equal(t, int64(1), hm.metricTimedOut.Count()-timedOutBefore)
		})
	}
}

// TestHybridRestartConcurrentStartHandshake verifies that concurrent StartHandshake callers
// caching packets cannot race with or lose packets during resetOutbound.
func TestHybridRestartConcurrentStartHandshake(t *testing.T) {
	ca, otherCS, initCS := newHybridPeers(t)
	respAddr := netip.MustParseAddr("10.0.0.3")

	hm, _ := newHybridTestManager(t, ca, initCS)
	hm.kem.frag.Store(&fragmentConfig{mode: fragmentNever})
	hm.config.retries = 20

	hm.StartHandshake(respAddr, nil)

	stop := make(chan struct{})
	var wg sync.WaitGroup
	wg.Add(1)
	go func() {
		defer wg.Done()
		for {
			select {
			case <-stop:
				return
			default:
				hm.StartHandshake(respAddr, func(hh *HandshakeHostInfo) {
					if len(hh.packetStore) < maxCachedPackets {
						hh.packetStore = append(hh.packetStore, &cachedPacket{packet: []byte("pkt")})
					}
				})
			}
		}
	}()

	for i := 0; i < 10; i++ {
		hh := hm.kem.queryOutboundByVpn(respAddr)
		require.NotNil(t, hh)
		hh.Lock()
		ok := hm.kem.buildMsg1(hh)
		msg1 := hh.outbound.msg
		idx := hh.hostinfo.localIndexId
		hh.Unlock()
		require.True(t, ok)

		via := ViaSender{UdpAddr: netip.AddrPortFrom(netip.MustParseAddr("192.0.2.20"), uint16(5000+i))}
		hm.kem.handleInitiatorContinuation(via, hh, idx, hybridMsg2(t, ca, otherCS, msg1))
	}

	close(stop)
	wg.Wait()

	finalHH := hm.kem.queryOutboundByVpn(respAddr)
	require.NotNil(t, finalHH)
	assert.NotEmpty(t, finalHH.packetStore)
}

// TestDualStyleCoexistence verifies that ixHandshakeManager and kemHandshakeManager
// can run concurrently inside one HandshakeManager (as needed for a curve migration)
// with shared index collision protection, isolated exchange caches, and coordinated ECMP state.
func TestDualStyleCoexistence(t *testing.T) {
	ca, hyRespCS, hyInitCS := newHybridPeers(t)
	hm, conn := newHybridTestManager(t, ca, hyRespCS)
	hm.kem.frag.Store(&fragmentConfig{mode: fragmentNever})

	peerA := netip.MustParseAddr("10.0.0.10")
	peerB := netip.MustParseAddr("10.0.0.11")

	// Start an IX outbound handshake and a Hybrid outbound handshake in the same manager.
	hm.ix.startHandshake(peerA, nil)
	hm.kem.startHandshake(peerB, nil)

	ixHH := hm.ix.queryVpnIp(peerA)
	hyHH := hm.kem.queryOutboundByVpn(peerB)
	require.NotNil(t, ixHH)
	require.NotNil(t, hyHH)

	// Allocate indexes on both; pendingIndexes must track both and keep them distinct.
	ixIdx, err := hm.ix.allocateIndex(ixHH)
	require.NoError(t, err)
	hyIdx, err := hm.kem.allocateOutboundIndex(hyHH)
	require.NoError(t, err)
	assert.NotEqual(t, ixIdx, hyIdx)
	assert.True(t, hm.hasPendingIndex(ixIdx))
	assert.True(t, hm.hasPendingIndex(hyIdx))

	// A responder CheckAndComplete colliding with either manager's pending index is rejected.
	_, err = hm.CheckAndComplete(&HostInfo{
		localIndexId: ixIdx,
		vpnAddrs:     []netip.Addr{netip.MustParseAddr("10.0.0.99")},
	}, hm.f)
	require.ErrorIs(t, err, ErrLocalIndexCollision)
	_, err = hm.CheckAndComplete(&HostInfo{
		localIndexId: hyIdx,
		vpnAddrs:     []netip.Addr{netip.MustParseAddr("10.0.0.98")},
	}, hm.f)
	require.ErrorIs(t, err, ErrLocalIndexCollision)

	// Complete a hybrid responder handshake while an IX outbound handshake is pending.
	via := ViaSender{UdpAddr: netip.MustParseAddrPort("192.0.2.2:4242")}
	msg1, im := hybridMsg1(t, ca, hyInitCS)
	var h1 header.H
	require.NoError(t, h1.Parse(msg1))
	hm.kem.handleMsg1(via, msg1, &h1, inboundInfo{validated: true})
	require.Equal(t, 1, pendingResponders(hm))

	var allIndexes []uint32
	hm.ForEachIndex(func(hi *HostInfo) {
		allIndexes = append(allIndexes, hi.localIndexId)
	})
	assert.Len(t, allIndexes, 3, "ForEachIndex must report IX outbound, Hybrid outbound, and Hybrid pending responder")

	sentMsg2 := conn.take()
	require.Len(t, sentMsg2, 1)
	msg3, res, err := im.ProcessPacket(nil, sentMsg2[0])
	require.NoError(t, err)
	require.Nil(t, res)
	var h3 header.H
	require.NoError(t, h3.Parse(msg3))
	hm.HandleIncoming(via, msg3, &h3)
	require.NotNil(t, hm.mainHostMap.QueryVpnAddr(netip.MustParseAddr("10.0.0.2")))

	// IX's CheckAndComplete must not treat Hybrid's (msg3, msg4) exchange on mainHostMap as an IX msg1 repeat.
	fakeIX := &HostInfo{
		localIndexId:      123456,
		remoteIndexId:     777,
		lastHandshakeTime: 0,
		vpnAddrs:          []netip.Addr{netip.MustParseAddr("10.0.0.2")},
		ConnectionState:   &ConnectionState{},
	}
	fakeIX.setHandshakeExchange(msg3[header.Len:], header.Encode(make([]byte, header.Len), header.Version, header.Handshake, header.HandshakeIXPSK0, 777, 2))
	_, err = hm.CheckAndComplete(fakeIX, hm.f)
	require.NotErrorIs(t, err, ErrAlreadySeen)

	// ECMP stays up if one manager times out while the other still has a pending attempt for the same gateway.
	sharedGW := netip.MustParseAddr("10.0.0.50")
	require.True(t, hm.ecmpGateways.isUp(sharedGW))
	hm.ix.startHandshake(sharedGW, nil)
	hm.kem.startHandshake(sharedGW, nil)
	ixGW := hm.ix.queryVpnIp(sharedGW)
	ixGW.Lock()
	hm.ix.timeoutHandshake(ixGW, sharedGW)
	ixGW.Unlock()
	assert.True(t, hm.ecmpGateways.isUp(sharedGW), "ECMP must stay up while hybrid still has an active attempt")

	hyGW := hm.kem.queryOutboundByVpn(sharedGW)
	hyGW.Lock()
	hm.kem.timeoutHandshake(hyGW, sharedGW)
	hyGW.Unlock()
	assert.False(t, hm.ecmpGateways.isUp(sharedGW), "ECMP marks down once both managers have no pending attempt and no tunnel")
}
