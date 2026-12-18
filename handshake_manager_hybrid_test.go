package nebula

import (
	"bytes"
	"context"
	"crypto/mlkem"
	"encoding/binary"
	"log/slog"
	"net/netip"
	"slices"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/flynn/noise"
	"github.com/rcrowley/go-metrics"
	"github.com/slackhq/nebula/cert"
	"github.com/slackhq/nebula/cert_test"
	"github.com/slackhq/nebula/config"
	"github.com/slackhq/nebula/handshake"
	"github.com/slackhq/nebula/handshake/fragment"
	"github.com/slackhq/nebula/header"
	"github.com/slackhq/nebula/noiseutil"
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
	return hybridMsg1WithIndex(t, ca, initiator, 777)
}

// hybridMsg1WithIndex is hybridMsg1 with an explicit initiator local index.
func hybridMsg1WithIndex(t *testing.T, ca cert.Certificate, initiator *CertState, index uint32) ([]byte, *handshake.Machine) {
	t.Helper()
	pool := cert.NewCAPool()
	require.NoError(t, pool.AddCA(ca))
	m, err := handshake.NewMachine(cert.Version2, initiator.GetCredential,
		func(c cert.Certificate) (*cert.CachedCertificate, error) {
			return pool.VerifyCertificate(time.Now(), c)
		},
		func() (uint32, error) { return index, nil }, true, header.HandshakeIX1MLKEM)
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
		if h.Subtype != header.HandshakeIX1MLKEM || h.MessageCounter != 2 {
			continue
		}
		fh, _, err := fragment.Parse(p[header.Len:])
		require.NoError(t, err)
		ids[fh.FragID]++
		n++
	}
	return ids, n
}

// decodeStage reassembles the first fragmented message of counter among pkts into the packet a Machine reads.
func decodeStage(t *testing.T, pkts [][]byte, counter uint64) []byte {
	t.Helper()
	var a *fragment.Assembly
	var h header.H
	for _, p := range pkts {
		require.NoError(t, h.Parse(p))
		if h.MessageCounter != counter {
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
	t.Fatalf("msg%d never completed", counter)
	return nil
}

// decodeMsg2 reassembles the msg2 among pkts into the packet the initiator's Machine reads.
func decodeMsg2(t *testing.T, pkts [][]byte) []byte {
	t.Helper()
	return decodeStage(t, pkts, 2)
}

// decodeFlight reassembles the message a handshakeFlight is sending.
func decodeFlight(t *testing.T, fl *handshakeFlight) []byte {
	t.Helper()
	now, _, err := fl.sender.Attempt(0)
	require.NoError(t, err)
	var h header.H
	require.NoError(t, h.Parse(now[0]))
	return decodeStage(t, now, h.MessageCounter)
}

// deliverMsg fragments msg under fragID and delivers its K data fragments to hm by via.
func deliverMsg(t *testing.T, hm *HandshakeManager, via ViaSender, msg []byte, fragID uint32) {
	t.Helper()
	s, err := fragment.NewSender(msg, fragID)
	require.NoError(t, err)
	now, _, err := s.Attempt(0)
	require.NoError(t, err)
	for _, p := range now {
		deliver(t, hm, via, p)
	}
}

// uniqueAddrs returns the distinct addresses in addrs, in first-seen order.
func uniqueAddrs(addrs []netip.AddrPort) []netip.AddrPort {
	var out []netip.AddrPort
	for _, a := range addrs {
		if !slices.Contains(out, a) {
			out = append(out, a)
		}
	}
	return out
}

// beginHybridHandshake starts hm's handshake with vpnAddr and has it send msg1 at once, as a lighthouse answering
// would, and returns it waiting for msg2.
func beginHybridHandshake(t *testing.T, hm *HandshakeManager, vpnAddr netip.Addr, cacheCb func(*HandshakeHostInfo)) *kemInitiator {
	t.Helper()
	hm.StartHandshake(vpnAddr, cacheCb)
	hm.kem.trigger(vpnAddr)
	hs := hm.kem.initiator(vpnAddr)
	require.NotNil(t, hs)
	require.Equal(t, kemAwaitMsg2, hs.phase)
	return hs
}

// deliver hands hm a handshake packet as if it arrived by via.
func deliver(t *testing.T, hm *HandshakeManager, via ViaSender, pkt []byte) {
	t.Helper()
	var h header.H
	require.NoError(t, h.Parse(pkt))
	hm.HandleIncoming(via, pkt, &h)
}

func handshakeStage(msg []byte) uint64 {
	if len(msg) < header.Len {
		return 0
	}
	return binary.BigEndian.Uint64(msg[8:16])
}

// A repeat of a hybrid msg1 while its responder waits for msg3 gets msg2 again, from the same responder, rather than
// starting a second handshake under a second index.
func TestHybridRepeatWhilePending(t *testing.T) {
	ca, responder, initiator := newHybridPeers(t)
	hm, conn := newHybridTestManager(t, ca, responder)
	via := ViaSender{UdpAddr: netip.MustParseAddrPort("192.0.2.2:4242")}
	msg1, _ := hybridMsg1(t, ca, initiator)
	in := inboundInfo{validated: true, fragID: 777}

	hm.kem.handleMsg1(via, msg1, in)
	require.Equal(t, 1, pendingResponders(hm))
	require.Equal(t, 1, pendingIndexes(hm))
	first, n := responderFragIDs(t, conn.take())
	require.Len(t, first, 1)
	assert.Equal(t, 7+3, n, "msg2 went out")

	// A copy that missed the fragID fast path is still deduplicated in admit.
	hm.kem.handleMsg1(via, msg1, inboundInfo{validated: true})
	assert.Equal(t, 1, pendingResponders(hm), "no second pending responder")
	assert.Equal(t, 1, pendingIndexes(hm), "no second index")
	again, n := responderFragIDs(t, conn.take())
	assert.Positive(t, n, "msg2 resent")
	assert.Len(t, again, 1)
	for id := range again {
		assert.Contains(t, first, id, "by the same responder")
	}

	// A copy is known by its sender's index before anything is computed for it.
	require.Same(t, onlyResponder(hm), hm.kem.answeredWhole(777, msg1[header.Len:]))
	hm.kem.handleMsg1(via, msg1, in)
	assert.Equal(t, 1, pendingResponders(hm))
	assert.Equal(t, 1, pendingIndexes(hm))
	again, n = responderFragIDs(t, conn.take())
	assert.Positive(t, n, "msg2 resent")
	for id := range again {
		assert.Contains(t, first, id, "by the same responder")
	}
}

// A pending handshake reads only the message it waits for. The counter in the header is not authenticated, so all it
// can do is have a packet dropped: the real msg3 labelled as msg2 is not read by the responder waiting for it, and
// costs that responder nothing. Labelled as itself it completes the tunnel.
func TestHybridReadsOnlyTheMessageItWaitsFor(t *testing.T) {
	ca, responder, initiator := newHybridPeers(t)
	hm, conn := newHybridTestManager(t, ca, responder)
	via := ViaSender{UdpAddr: netip.MustParseAddrPort("192.0.2.2:4242")}
	msg1, im := hybridMsg1(t, ca, initiator)

	hm.kem.handleMsg1(via, msg1, inboundInfo{validated: true, fragID: 777})
	msg3, res, err := im.ProcessPacket(nil, decodeMsg2(t, conn.take()))
	require.NoError(t, err)
	require.Nil(t, res)

	send := func(msg []byte) {
		s, err := fragment.NewSender(msg, 777)
		require.NoError(t, err)
		pkts, later, err := s.Attempt(0)
		require.NoError(t, err)
		for _, p := range append(pkts, later...) {
			deliver(t, hm, via, p)
		}
	}

	pr := onlyResponder(hm)
	for _, counter := range []uint64{2, 4, 5} {
		mislabelled := append([]byte(nil), msg3...)
		binary.BigEndian.PutUint64(mislabelled[8:16], counter)
		send(mislabelled)
		deliver(t, hm, via, mislabelled)
	}
	assert.Equal(t, 1, pendingResponders(hm), "msg3 under another counter is not read")
	assert.Nil(t, pr.msg3.a, "nor collected")
	assert.Nil(t, hm.mainHostMap.QueryVpnAddr(netip.MustParseAddr("10.0.0.2")))
	assert.Empty(t, conn.take())

	send(msg3)
	assert.Zero(t, pendingResponders(hm), "msg3 completes the responder")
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
	in := inboundInfo{validated: true, fragID: 777}

	hm.kem.handleMsg1(via, msg1, in)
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

	hm.kem.handleMsg1(via, msg1, in)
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
	in := inboundInfo{validated: true, fragID: 777}
	hm.kem.handleMsg1(direct, msg1, in)
	require.Equal(t, 1, pendingResponders(hm))
	require.NotEmpty(t, conn.take())
	pending := onlyResponder(hm)

	hm.kem.handleMsg1(denied, msg1, in)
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
	assert.Equal(t, direct.UdpAddr, pending.from.UdpAddr, "a pending responder's remote waits for msg3")
	assert.Zero(t, hm.kem.pendingHostsLen(), "no handshake of our own was started")
	assert.Equal(t, 1, pendingResponders(hm))
	assert.Equal(t, 1, pendingIndexes(hm))
}

// A node answers msg1s for its own curve only.
func TestHybridAnswersPattern(t *testing.T) {
	ca, responder, _ := newHybridPeers(t)
	via := ViaSender{UdpAddr: netip.MustParseAddrPort("192.0.2.1:4242")}

	hybrid, _ := newHybridTestManager(t, ca, responder)
	assert.True(t, hybrid.answersPattern(via, header.HandshakeIX1MLKEM))
	assert.False(t, hybrid.answersPattern(via, header.HandshakeIXPSK0))

	classical, _ := newFragTestManager(t)
	assert.True(t, classical.answersPattern(via, header.HandshakeIXPSK0))
	assert.False(t, classical.answersPattern(via, header.HandshakeIX1MLKEM))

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

	// Hybrid fragments reach the table on a hybrid node.
	p, h = hybridMsg1Fragment(t, 9)
	hybrid.HandleIncoming(via, p, h)
	assert.Equal(t, 1, hybrid.kem.fragTable.Len())

	// A malformed (unfragmented) hybrid msg1 is dropped before creating state.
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

// A hybrid node initiates ix1_mlkem, always sending msg1 as fragments.
func TestHybridInitiates(t *testing.T) {
	ca, responder, _ := newHybridPeers(t)
	hm, _ := newHybridTestManager(t, ca, responder)
	hh := testInitiator(hm, netip.MustParseAddr("10.0.0.2"))
	require.True(t, hm.kem.begin(hh))
	assert.Equal(t, header.HandshakeIX1MLKEM, hh.machine.Subtype())
	assert.Equal(t, kemAwaitMsg2, hh.phase)
	assert.Same(t, hh, hm.kem.pending(hh.hostinfo.localIndexId), "found by the index it took")

	require.NotNil(t, hh.flight.sender, "msg1 travels as fragments")
	now, later, err := hh.flight.packets()
	require.NoError(t, err)
	for _, p := range append(now, later...) {
		var h header.H
		require.NoError(t, h.Parse(p))
		assert.Equal(t, header.HandshakeIX1MLKEM, h.Subtype)
		assert.LessOrEqual(t, len(p), fragment.MaxPacketLen)
	}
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

	// A stale msg1 retry still in flight draws no msg2.
	answers, _ = feed(direct, attempt())
	assert.Zero(t, answers)
	assert.Zero(t, pendingIndexes(hm), "a repeat after completion starts nothing")

	// Nothing was kept of the replayed msg1 either: it is dropped before it is reassembled.
	assert.Zero(t, hm.kem.fragTable.Len())
	assert.Zero(t, pendingResponders(hm))
}

// TestHybridForgedMsg2 simulates an active attacker who broke X25519 DH
// (holds the responder's certificate and X25519 private key, but lacks its static ML-KEM private key) and forges msg2.
// The initiator holds queued application packets, never replaces or poisons an existing healthy tunnel, starts over
// without the forger's address, and times out cleanly if the real responder never answers.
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
	attackerCred, err := handshake.NewCredential(respCert, forgedPriv, noiseutil.CipherAESGCM)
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

	// timeOut runs the handshake out of tries.
	timeOut := func(t *testing.T, hm *HandshakeManager, hs *kemInitiator) {
		t.Helper()
		for range hm.config.retries + 1 {
			hm.kem.retry(kemRetry{hs: hs, timer: hs.timer})
		}
		require.Equal(t, kemEnded, hs.phase)
	}

	t.Run("initial handshake holds queued packets and times out cleanly", func(t *testing.T) {
		hm, conn := newHybridTestManager(t, ca, initCS)
		timedOut := hm.metricTimedOut.Count()

		flushed := 0
		hs := beginHybridHandshake(t, hm, respAddr, func(hh *HandshakeHostInfo) {
			hh.packetStore = append(hh.packetStore, &cachedPacket{
				messageType: header.Message,
				packet:      []byte("secret app payload"),
				callback: func(_ header.MessageType, _ header.MessageSubType, _ *HostInfo, _, _, _ []byte) {
					flushed++
				},
			})
		})
		index := hs.hostinfo.localIndexId

		msg2, _ := forgedMsg2For(t, decodeFlight(t, hs.flight))
		deliverMsg(t, hm, via, msg2, 4242)

		// flynn/noise sends the static public key derived from forgedPriv in s, so the forged msg2 fails
		// certificate verification. That costs the handshake a try and the forger's address, nothing more: it
		// starts over and goes on trying the peer.
		assert.Zero(t, flushed, "queued packets must not flush on forged msg2")
		assert.Nil(t, hm.mainHostMap.QueryVpnAddr(respAddr), "forged msg2 must not enter mainHostMap")
		assert.Empty(t, conn.take(), "msg3 must not be sent after forged msg2")
		assert.Same(t, hs, hm.kem.initiator(respAddr), "the handshake goes on")
		assert.Equal(t, kemAwaitMsg2, hs.phase, "with a new msg1")
		assert.Equal(t, int64(1), hs.counter, "at the cost of a try")
		assert.Len(t, hs.packetStore, 1, "holding what was queued")
		assert.Contains(t, hs.ignoredRemotes, via.UdpAddr)
		assert.False(t, hm.hasPendingIndex(index), "under a new index")
		assert.NotEqual(t, index, hs.hostinfo.localIndexId)

		// The same forgery again is not read: it names an index that is gone, and comes from an ignored address.
		deliverMsg(t, hm, via, msg2, 4242)
		assert.Equal(t, int64(1), hs.counter)

		timeOut(t, hm, hs)
		assert.Zero(t, flushed)
		assert.Nil(t, hm.kem.initiator(respAddr))
		assert.Zero(t, pendingIndexes(hm))
		assert.Equal(t, int64(1), hm.metricTimedOut.Count()-timedOut)
	})

	t.Run("rekey with forged msg2 preserves existing healthy tunnel and timestamp", func(t *testing.T) {
		hm, _ := newHybridTestManager(t, ca, initCS)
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

		hs := beginHybridHandshake(t, hm, respAddr, nil)
		index := hs.hostinfo.localIndexId
		msg2, _ := forgedMsg2For(t, decodeFlight(t, hs.flight))
		deliverMsg(t, hm, via, msg2, 4242)

		check := func() {
			t.Helper()
			assert.Same(t, existing, hm.mainHostMap.QueryVpnAddr(respAddr))
			assert.Equal(t, origTimestamp, hm.mainHostMap.QueryVpnAddr(respAddr).lastHandshakeTime)
			assert.Nil(t, hm.mainHostMap.QueryIndex(index))
			hi, ready := hm.GetOrHandshake(respAddr, nil)
			assert.True(t, ready)
			assert.Same(t, existing, hi)
			assert.True(t, hm.ecmpGateways.isUp(respAddr))
		}
		check()
		assert.Same(t, hs, hm.kem.initiator(respAddr), "the handshake goes on")

		timeOut(t, hm, hs)
		assert.Nil(t, hm.kem.initiator(respAddr))
		check()
	})
}

// TestHybridResponderMsg4 verifies that a completed hybrid responder sends a single unfragmented
// msg4, answers repeated msg3 fragments with cached msg4 until the initiator is heard on the tunnel,
// and leaves ix_psk0 unchanged.
func TestHybridResponderMsg4(t *testing.T) {
	via := ViaSender{UdpAddr: netip.MustParseAddrPort("192.0.2.2:4242")}
	initAddr := netip.MustParseAddr("10.0.0.2")

	completeResponder := func(t *testing.T) (*HandshakeManager, *fragRecordingConn, *HostInfo, *handshake.Machine, []byte) {
		t.Helper()
		ca, responder, initiator := newHybridPeers(t)
		hm, conn := newHybridTestManager(t, ca, responder)
		hm.kem.repairDelay.Store(int64(20 * time.Millisecond))

		msg1, im := hybridMsg1(t, ca, initiator)
		hm.kem.handleMsg1(via, msg1, inboundInfo{validated: true, fragID: 777})

		msg2 := decodeMsg2(t, conn.take())
		msg3, res, err := im.ProcessPacket(nil, msg2)
		require.NoError(t, err)
		require.Nil(t, res)

		deliverMsg(t, hm, via, msg3, 777)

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

	t.Run("single unfragmented msg4", func(t *testing.T) {
		t.Parallel()
		hm, conn, _, im, _ := completeResponder(t)

		sent := conn.take()
		require.Len(t, sent, 1, "responder sends exactly one msg4")
		assertMsg4Header(t, sent[0])

		hm.kem.sendDueRepairs(time.Now().Add(time.Second))
		assert.Empty(t, conn.take(), "no delayed msg4 follow-ups or repair fragments")
		assert.Zero(t, hm.kem.repairs.len())

		out, res, err := im.ProcessPacket(nil, sent[0])
		require.NoError(t, err)
		require.Nil(t, out)
		require.NotNil(t, res)
	})

	t.Run("repeated msg3 resends cached msg4", func(t *testing.T) {
		t.Parallel()
		hm, conn, hi, im, msg3 := completeResponder(t)
		sent := conn.take()
		require.Len(t, sent, 1)
		wantMsg4 := sent[0]
		assertMsg4Header(t, wantMsg4)

		// Every K matching msg3 fragments draws cached msg4.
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
		deliver(t, hm, via, badFrag)
		assert.Empty(t, conn.take())

		// K matching fragments draw one cached msg4.
		for _, p := range data {
			deliver(t, hm, via, p)
		}
		sent = conn.take()
		require.Len(t, sent, 1, "K matching msg3 fragments must draw cached msg4")
		got := sent[0]
		assert.Equal(t, wantMsg4, got)

		// Once the initiator completes and sends traffic, repeated msg3 draws nothing.
		completeInitiatorAndSend(t, im, got, hi)
		for _, p := range data {
			deliver(t, hm, via, p)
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
		delay := defaultHandshakeConfig.repairDelay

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

		hm.ix.beginHandshake(via, msg1)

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
// does not race with concurrent lookups of the responder by copies of its msg1.
func TestHybridResponderConcurrentMsg1Lookup(t *testing.T) {
	ca, responder, initiator := newHybridPeers(t)
	via := ViaSender{UdpAddr: netip.MustParseAddrPort("192.0.2.2:4242")}
	initAddr := netip.MustParseAddr("10.0.0.2")

	for range 20 {
		hm, conn := newHybridTestManager(t, ca, responder)

		msg1, im := hybridMsg1(t, ca, initiator)
		hm.kem.handleMsg1(via, msg1, inboundInfo{validated: true, fragID: 777})

		msg2 := decodeMsg2(t, conn.take())
		msg3, res, err := im.ProcessPacket(nil, msg2)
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
				if pr := hm.kem.answeredWhole(777, msg1[header.Len:]); pr != nil {
					assert.Equal(t, uint64(2), handshakeStage(pr.msg2), "msg1 repeat must always snapshot msg2, never msg4")
				}
			}
		}()
		go func() {
			defer wg.Done()
			for !done.Load() {
				if pr := hm.kem.answered(fh1, sym1); pr != nil {
					assert.Equal(t, uint64(2), handshakeStage(pr.msg2), "msg1 fragment repeat must always snapshot msg2, never msg4")
				}
			}
		}()

		deliverMsg(t, hm, via, msg3, 777)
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

	initAddr := netip.MustParseAddr("10.0.0.2")
	realRemote := netip.MustParseAddrPort("192.0.2.10:4242")
	attackerRemote := netip.MustParseAddrPort("198.51.100.99:4242")

	// Pre-populate the lighthouse cache with the peer's real learned remote.
	rl := hm.lightHouse.QueryCache([]netip.Addr{initAddr})
	rl.LearnRemote(initAddr, realRemote)
	require.Equal(t, []netip.AddrPort{realRemote}, rl.CopyAddrs(nil))

	// Deliver an unauthenticated msg1 from attackerRemote claiming initAddr.
	msg1, im := hybridMsg1(t, ca, initiator)
	hm.kem.handleMsg1(ViaSender{UdpAddr: attackerRemote}, msg1, inboundInfo{validated: true, fragID: 777})

	require.Equal(t, 1, pendingResponders(hm))
	assert.Equal(t, []netip.AddrPort{realRemote}, rl.CopyAddrs(nil), "unauthenticated msg1 must not poison learned remotes")

	// Complete the handshake with an authenticated msg3 from a new real path; only now should
	// the remote be learned on the shared RemoteList.
	msg2 := decodeMsg2(t, conn.take())
	msg3, res, err := im.ProcessPacket(nil, msg2)
	require.NoError(t, err)
	require.Nil(t, res)

	newRealRemote := netip.MustParseAddrPort("192.0.2.20:4242")
	deliverMsg(t, hm, ViaSender{UdpAddr: newRealRemote}, msg3, 777)

	require.NotNil(t, hm.mainHostMap.QueryVpnAddr(initAddr))
	assert.Contains(t, rl.CopyAddrs(nil), newRealRemote, "authenticated msg3 should learn the peer's remote")
	assert.NotContains(t, rl.CopyAddrs(nil), attackerRemote, "unauthenticated msg1 remote must never enter RemoteList")
}

// TestHybridUnauthenticatedMsg2DoesNotBlockRemote verifies that an unauthenticated IX1+MLKEM
// msg2 carrying a wrong peer's cert or this node's own cert never permanently blocks via on the
// shared RemoteList and never drops queued packets: instead the handshake starts over at once
// with a new msg1, ignoring via until it ends.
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

			rl := hm.lightHouse.QueryCache([]netip.Addr{respAddr})
			rl.LearnRemote(respAddr, peerVia.UdpAddr)
			rl.LearnRemote(netip.MustParseAddr("10.0.0.254"), altVia.UdpAddr)

			hs := beginHybridHandshake(t, hm, respAddr, func(hh *HandshakeHostInfo) {
				hh.packetStore = append(hh.packetStore, &cachedPacket{packet: []byte("queued")})
			})
			assert.ElementsMatch(t, []netip.AddrPort{peerVia.UdpAddr, altVia.UdpAddr}, uniqueAddrs(conn.takeAddrs()), "msg1 goes to both")
			origIdx := hs.hostinfo.localIndexId
			origFlight := hs.flight
			origMachine := hs.machine
			// A msg2 from another responder is in pieces when the handshake starts over, and must not survive it.
			feedMsg2(t, &hs.slots, msg2Fragments(t, make([]byte, 3000), 1001)[0])
			nSlots, _ := slotsUsed(&hs.slots)
			require.Equal(t, 1, nSlots)

			deliverMsg(t, hm, peerVia, hybridMsg2(t, ca, tc.responderCS, decodeFlight(t, origFlight)), 888)

			require.Same(t, hs, hm.kem.initiator(respAddr), "the handshake starts over instead of dropping queued traffic")
			assert.Equal(t, kemAwaitMsg2, hs.phase, "with a new msg1 at once")
			assert.Equal(t, int64(1), hs.counter, "which is a try")
			assert.NotSame(t, origMachine, hs.machine)
			assert.NotSame(t, origFlight, hs.flight)
			assert.False(t, origFlight.wantsRepair(), "delayed repairs for old msg1 must be cancelled")
			assert.NotEqual(t, origIdx, hs.hostinfo.localIndexId)
			assert.Same(t, hs, hm.kem.pending(hs.hostinfo.localIndexId))
			assert.False(t, hm.hasPendingIndex(origIdx), "old index must be removed from pendingIndexes")
			assert.Equal(t, 1, pendingIndexes(hm))
			nSlots, _ = slotsUsed(&hs.slots)
			assert.Zero(t, nSlots, "fragment slots must be cleared")
			assert.Len(t, hs.packetStore, 1, "queued packets must be preserved")
			assert.Equal(t, []netip.AddrPort{peerVia.UdpAddr}, hs.ignoredRemotes, "offending remote ignored")
			assert.Empty(t, rl.CopyBlockedRemotes(), "shared RemoteList must not permanently block remote on unauthenticated msg2")
			assert.Equal(t, []netip.AddrPort{altVia.UdpAddr}, uniqueAddrs(conn.takeAddrs()), "the new msg1 skips peerVia")

			// Nothing more from peerVia is read, and tries skip it too.
			deliverMsg(t, hm, peerVia, hybridMsg2(t, ca, tc.responderCS, decodeFlight(t, hs.flight)), 888)
			assert.Equal(t, int64(1), hs.counter)
			hm.kem.retry(kemRetry{hs: hs, timer: hs.timer})
			assert.Equal(t, []netip.AddrPort{altVia.UdpAddr}, uniqueAddrs(conn.takeAddrs()))

			// Once the handshake ends, a new one starts clean and can reach peerVia again.
			hm.DeleteHostInfo(hs.hostinfo)
			fresh := beginHybridHandshake(t, hm, respAddr, nil)
			assert.Empty(t, fresh.ignoredRemotes)
			assert.Contains(t, uniqueAddrs(conn.takeAddrs()), peerVia.UdpAddr, "peerVia must not remain blocked after the handshake ends")
		})
	}
}

// TestHybridUnauthenticatedMsg2BoundedRestarts verifies that a handshake made to start over by
// wrong-host msg2s, each from another spoofed address or through a relay that can not be
// named, does so within the tries msg1 has, and times out cleanly instead of looping forever.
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
			hm.config.retries = 3

			rl := hm.lightHouse.QueryCache([]netip.Addr{respAddr})
			rl.LearnRemote(respAddr, netip.MustParseAddrPort("192.0.2.1:4242"))

			hs := beginHybridHandshake(t, hm, respAddr, nil)
			timedOutBefore := hm.metricTimedOut.Count()

			for i := int64(1); i <= hm.config.retries+1; i++ {
				require.Same(t, hs, hm.kem.initiator(respAddr), "should still be pending before wrong msg2 %d", i)
				via := ViaSender{UdpAddr: netip.AddrPortFrom(netip.MustParseAddr("192.0.2.10"), uint16(4000+i))}
				if relayed {
					via = ViaSender{IsRelayed: true}
				}
				deliverMsg(t, hm, via, hybridMsg2(t, ca, otherCS, decodeFlight(t, hs.flight)), 888)

				if i <= hm.config.retries {
					assert.Equal(t, kemAwaitMsg2, hs.phase)
					assert.Equal(t, i, hs.counter, "each start over is a try")
					if !relayed {
						assert.Len(t, hs.ignoredRemotes, int(i))
					}
				}
			}

			assert.Nil(t, hm.kem.initiator(respAddr), "handshake must time out once msg1 has had its tries")
			assert.Equal(t, kemEnded, hs.phase)
			assert.Zero(t, pendingIndexes(hm))
			assert.Equal(t, int64(1), hm.metricTimedOut.Count()-timedOutBefore)
		})
	}
}

// A relay that hands back a msg2 the handshake can not go on from is ignored like an address: nothing more that
// comes through it is read, so it costs the handshake one try, not one each time it answers.
func TestHybridRelayedWrongResponderIgnoresRelay(t *testing.T) {
	ca, otherCS, initCS := newHybridPeers(t)
	respAddr := netip.MustParseAddr("10.0.0.3")
	hm, _ := newHybridTestManager(t, ca, initCS)
	relayVia := newFuzzRelayVia(hm, respAddr)

	hs := beginHybridHandshake(t, hm, respAddr, nil)
	deliverMsg(t, hm, relayVia, hybridMsg2(t, ca, otherCS, decodeFlight(t, hs.flight)), 888)
	require.Equal(t, int64(1), hs.counter)
	assert.Equal(t, []netip.Addr{relayVia.relayHI.vpnAddrs[0]}, hs.ignoredRelays)

	for range 3 {
		deliverMsg(t, hm, relayVia, hybridMsg2(t, ca, otherCS, decodeFlight(t, hs.flight)), 888)
	}
	assert.Equal(t, int64(1), hs.counter, "what the relay hands back is not read again")
	assert.Equal(t, kemAwaitMsg2, hs.phase)
}

// A msg2 from the right host that can not be answered, here one that claims a relay it does not name, is as much use
// as one from the wrong host: the handshake starts over rather than send msg3 nowhere for the rest of its tries.
func TestHybridMsg2ByPathWithNoWayBack(t *testing.T) {
	ca, responderCS, initCS := newHybridPeers(t)
	respAddr := netip.MustParseAddr("10.0.0.1")
	hm, conn := newHybridTestManager(t, ca, initCS)
	rl := hm.lightHouse.QueryCache([]netip.Addr{respAddr})
	rl.LearnRemote(respAddr, netip.MustParseAddrPort("192.0.2.1:4242"))

	hs := beginHybridHandshake(t, hm, respAddr, nil)
	conn.take()
	msg1 := hs.flight

	deliverMsg(t, hm, ViaSender{IsRelayed: true}, hybridMsg2(t, ca, responderCS, decodeFlight(t, msg1)), 888)
	assert.Equal(t, kemAwaitMsg2, hs.phase)
	assert.Equal(t, int64(1), hs.counter)
	assert.NotSame(t, msg1, hs.flight)
	assert.False(t, msg1.wantsRepair())
	sent := conn.take()
	require.NotEmpty(t, sent, "a new msg1")
	assert.Equal(t, uint64(1), handshakeStage(sent[0]))

	// By a path that exists msg3 takes msg1's place, bound to that path, with tries of its own.
	via := ViaSender{UdpAddr: netip.MustParseAddrPort("192.0.2.1:4242")}
	msg1 = hs.flight
	hs.counter = 7
	deliverMsg(t, hm, via, hybridMsg2(t, ca, responderCS, decodeFlight(t, msg1)), 888)
	assert.Equal(t, kemAwaitMsg4, hs.phase)
	assert.False(t, msg1.wantsRepair(), "a delayed repair of msg1 is no longer wanted")
	assert.NotNil(t, hs.flight.path)
	assert.Equal(t, int64(1), hs.counter)
	sent = conn.take()
	require.NotEmpty(t, sent, "msg3")
	assert.Equal(t, uint64(3), handshakeStage(sent[0]))
	assert.Equal(t, 1, pendingIndexes(hm))
}

// TestHybridRestartConcurrentStartHandshake verifies that concurrent StartHandshake callers
// caching packets cannot race with or lose packets while the handshake starts over.
func TestHybridRestartConcurrentStartHandshake(t *testing.T) {
	ca, otherCS, initCS := newHybridPeers(t)
	respAddr := netip.MustParseAddr("10.0.0.3")

	hm, _ := newHybridTestManager(t, ca, initCS)
	hm.config.retries = 20

	hs := beginHybridHandshake(t, hm, respAddr, nil)

	stop := make(chan struct{})
	cached := make(chan struct{})
	var cachedOnce sync.Once
	var first *cachedPacket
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
					cachedOnce.Do(func() {
						first = hh.packetStore[0]
						close(cached)
					})
				})
			}
		}
	}()

	// Restart only once a packet is cached. The caller keeps refilling packetStore, so the test checks that this first
	// packet survives every restart, not just that the store is non-empty.
	<-cached

	for i := 0; i < 10; i++ {
		hs.Lock()
		msg1 := decodeFlight(t, hs.flight)
		hs.Unlock()

		via := ViaSender{UdpAddr: netip.AddrPortFrom(netip.MustParseAddr("192.0.2.20"), uint16(5000+i))}
		deliverMsg(t, hm, via, hybridMsg2(t, ca, otherCS, msg1), 888)
	}

	close(stop)
	wg.Wait()

	require.Same(t, hs, hm.kem.initiator(respAddr))
	assert.Equal(t, int64(10), hs.counter)
	require.NotEmpty(t, hs.packetStore)
	assert.Same(t, first, hs.packetStore[0], "a restart dropped a cached packet")
}

// TestDualStyleCoexistence verifies that ixHandshakeManager and kemHandshakeManager
// can run concurrently inside one HandshakeManager (as needed for a curve migration)
// with shared index collision protection, isolated exchange caches, and coordinated ECMP state.
func TestDualStyleCoexistence(t *testing.T) {
	ca, hyRespCS, hyInitCS := newHybridPeers(t)
	hm, conn := newHybridTestManager(t, ca, hyRespCS)

	peerA := netip.MustParseAddr("10.0.0.10")
	peerB := netip.MustParseAddr("10.0.0.11")

	// Start an IX outbound handshake and a Hybrid outbound handshake in the same manager.
	hm.ix.startHandshake(peerA, nil)
	hm.kem.startHandshake(peerB, nil)

	ixHH := hm.ix.queryVpnIp(peerA)
	hyHH := hm.kem.initiator(peerB)
	require.NotNil(t, ixHH)
	require.NotNil(t, hyHH)

	// Allocate indexes on both; pendingIndexes must track both and keep them distinct.
	ixIdx, err := hm.ix.allocateIndex(ixHH)
	require.NoError(t, err)
	hm.kem.trigger(peerB)
	hyIdx := hyHH.hostinfo.localIndexId
	require.NotZero(t, hyIdx)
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
	hm.kem.handleMsg1(via, msg1, inboundInfo{validated: true, fragID: 777})
	require.Equal(t, 1, pendingResponders(hm))

	var allIndexes []uint32
	hm.ForEachIndex(func(hi *HostInfo) {
		allIndexes = append(allIndexes, hi.localIndexId)
	})
	assert.Len(t, allIndexes, 3, "ForEachIndex must report IX outbound, Hybrid outbound, and Hybrid pending responder")

	msg2 := decodeMsg2(t, conn.take())
	msg3, res, err := im.ProcessPacket(nil, msg2)
	require.NoError(t, err)
	require.Nil(t, res)
	deliverMsg(t, hm, via, msg3, 777)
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

	hyGW := hm.kem.initiator(sharedGW)
	hyGW.Lock()
	hm.kem.timeout(hyGW)
	hyGW.Unlock()
	assert.False(t, hm.ecmpGateways.isUp(sharedGW), "ECMP marks down once both managers have no pending attempt and no tunnel")
}

// TestHybridManagersComplete runs a whole handshake between two managers: msg1 leaves no
// tunnel on the responder, msg2 none on the initiator, msg3 makes the responder's and msg4 the initiator's, and
// neither side is left holding anything for the handshake.
func TestHybridManagersComplete(t *testing.T) {
	ca, respCS, initCS := newHybridPeers(t)
	pool := cert.NewCAPool()
	require.NoError(t, pool.AddCA(ca))
	respVpn := netip.MustParseAddr("10.0.0.1")
	initVpn := netip.MustParseAddr("10.0.0.2")
	toResp := ViaSender{UdpAddr: netip.MustParseAddrPort("198.51.100.2:4242")}
	toInit := ViaSender{UdpAddr: netip.MustParseAddrPort("198.51.100.1:4242")}

	initHM, initConn := newFuzzHybridManager(t, pool, initCS)
	respHM, respConn := newFuzzHybridManager(t, pool, respCS)
	initHM.lightHouse.QueryCache([]netip.Addr{respVpn}).LearnRemote(respVpn, toInit.UdpAddr)
	// pump delivers everything one side sent to the other and returns how many packets that was.
	pump := func(from *fragRecordingConn, to *HandshakeManager, via ViaSender) int {
		pkts := from.take()
		for _, p := range pkts {
			deliver(t, to, via, p)
		}
		return len(pkts)
	}

	flushed := 0
	hs := beginHybridHandshake(t, initHM, respVpn, func(hh *HandshakeHostInfo) {
		hh.packetStore = append(hh.packetStore, &cachedPacket{
			messageType: header.Message,
			packet:      []byte("queued"),
			callback: func(_ header.MessageType, _ header.MessageSubType, _ *HostInfo, _, _, _ []byte) {
				flushed++
			},
		})
	})

	require.Positive(t, pump(initConn, respHM, toResp), "msg1")
	require.Equal(t, 1, pendingResponders(respHM))
	require.Nil(t, respHM.mainHostMap.QueryVpnAddr(initVpn), "msg1 proves nothing, so it makes no tunnel")

	require.Positive(t, pump(respConn, initHM, toInit), "msg2")
	require.Equal(t, kemAwaitMsg4, hs.phase)
	require.Nil(t, initHM.mainHostMap.QueryVpnAddr(respVpn), "nor does msg2")
	require.Zero(t, flushed)

	require.Positive(t, pump(initConn, respHM, toResp), "msg3")
	respHI := respHM.mainHostMap.QueryVpnAddr(initVpn)
	require.NotNil(t, respHI, "msg3 makes the responder's tunnel")
	assert.Zero(t, pendingResponders(respHM))
	assert.Zero(t, pendingIndexes(respHM))
	assert.Equal(t, toResp.UdpAddr, respHI.GetRemote())

	// msg4 is one packet. A msg3 that came as fragments draws it once for the fragments that
	// made it whole and again for its repair, which is a copy's worth on its own for so small a message.
	msg4s := respConn.take()
	require.NotEmpty(t, msg4s, "msg4")
	for _, p := range msg4s {
		var h header.H
		require.NoError(t, h.Parse(p))
		assert.Equal(t, header.HandshakeIX1MLKEM, h.Subtype)
		assert.Equal(t, uint64(4), h.MessageCounter)
		assert.Equal(t, msg4s[0], p)
		deliver(t, initHM, toInit, p)
	}
	initHI := initHM.mainHostMap.QueryVpnAddr(respVpn)
	require.NotNil(t, initHI, "msg4 makes the initiator's")
	assert.Same(t, hs.hostinfo, initHI)
	assert.Equal(t, toInit.UdpAddr, initHI.GetRemote())
	assertTunnelsMatch(t, initHI, respHI)
	assert.Equal(t, 1, flushed, "what was queued goes once the tunnel is up")
	assert.Equal(t, kemEnded, hs.phase)
	assert.Nil(t, initHM.kem.initiator(respVpn))
	assert.Zero(t, pendingIndexes(initHM))
	assert.False(t, initHM.hasPendingIndex(initHI.localIndexId))

	// The handshake's next try was still set when it ended, and is not its any more.
	initHM.kem.retry(kemRetry{hs: hs, timer: hs.timer})
	assert.Empty(t, initConn.take())
	assert.Empty(t, respConn.take())
}

// The responders waiting for msg3 are capped. When they are all too young to have heard back, a new msg1 is turned
// away and keeps nothing; once the oldest has had its chance it makes room.
func TestHybridResponderTableIsBounded(t *testing.T) {
	ca, responder, initiator := newHybridPeers(t)
	hm, conn := newHybridTestManager(t, ca, responder)
	via := ViaSender{UdpAddr: netip.MustParseAddrPort("192.0.2.2:4242")}
	in := inboundInfo{validated: true, fragID: 777}

	now := time.Now()
	waiting := make([]*kemResponder, DefaultHandshakeMaxPendingResponders)
	for i := range waiting {
		waiting[i] = &kemResponder{localIndex: uint32(100000 + i), remoteIndex: uint32(200000 + i), created: now}
		addTestResponder(hm, waiting[i])
	}
	assert.True(t, hm.kem.underLoad())

	beforeGlobal := hm.metricRejectedRespondersFull.Count()
	beforePeer := hm.metricRejectedPeerRespondersFull.Count()
	beforeEvicted := hm.metricRespondersEvicted.Count()
	beforePeerEvicted := hm.metricRespondersPeerEvicted.Count()
	msg1, _ := hybridMsg1(t, ca, initiator)
	hm.kem.handleMsg1(via, msg1, in)
	assert.Empty(t, conn.take(), "no room, and nobody old enough to make any")
	assert.Equal(t, DefaultHandshakeMaxPendingResponders, pendingResponders(hm))
	assert.Equal(t, DefaultHandshakeMaxPendingResponders, pendingIndexes(hm), "no index is kept for it")
	assert.Equal(t, kemResponderPending, waiting[0].state.Load())
	assert.Equal(t, int64(1), hm.metricRejectedRespondersFull.Count()-beforeGlobal)
	assert.Zero(t, hm.metricRejectedPeerRespondersFull.Count()-beforePeer)
	assert.Zero(t, hm.metricRespondersEvicted.Count()-beforeEvicted)
	assert.Zero(t, hm.metricRespondersPeerEvicted.Count()-beforePeerEvicted)

	waiting[0].created = now.Add(-2 * kemResponderGrace)
	hm.kem.handleMsg1(via, msg1, in)
	assert.NotEmpty(t, conn.take(), "the oldest makes room")
	assert.Equal(t, DefaultHandshakeMaxPendingResponders, pendingResponders(hm))
	assert.Equal(t, DefaultHandshakeMaxPendingResponders, pendingIndexes(hm))
	assert.Equal(t, kemResponderGone, waiting[0].state.Load())
	assert.Nil(t, hm.kem.pending(waiting[0].localIndex), "and gives up its index")
	assert.Equal(t, int64(1), hm.metricRejectedRespondersFull.Count()-beforeGlobal)
	assert.Zero(t, hm.metricRejectedPeerRespondersFull.Count()-beforePeer)
	assert.Equal(t, int64(1), hm.metricRespondersEvicted.Count()-beforeEvicted)
	assert.Zero(t, hm.metricRespondersPeerEvicted.Count()-beforePeerEvicted)
	hm.kem.mu.RLock()
	assert.Same(t, waiting[1], hm.kem.responders.oldest)
	assert.Equal(t, uint32(777), hm.kem.responders.newest.remoteIndex)
	hm.kem.mu.RUnlock()
	checkKEMInvariants(t, hm)
}

// When the global pending-responder table is full of entries younger than kemResponderGrace, handleMsg1 rejects
// new msg1 packets before ProcessPacket (avoiding handshake crypto and index reservation), while still resending
// msg2 for repeats of already-answered msg1s. Once the oldest entry passes kemResponderGrace, msg1 proceeds.
func TestHybridResponderGlobalCapPreCheck(t *testing.T) {
	ca, _, caKey, _ := cert_test.NewTestCaCert(cert.Version2, cert.Curve_Ed25519_MLKEM768_MLDSA65, time.Time{}, time.Time{}, nil, nil, nil)
	mkPeer := func(name, network string) *CertState {
		c, _, keyPEM, _ := cert_test.NewTestCert(cert.Version2, cert.Curve_Ed25519_MLKEM768_MLDSA65, ca, caKey, name, time.Time{}, time.Time{}, []netip.Prefix{netip.MustParsePrefix(network)}, nil, nil)
		key, _, curve, err := cert.UnmarshalPrivateKeyFromPEM(keyPEM)
		require.NoError(t, err)
		cs, err := newCertState(cert.Version2, nil, c, false, curve, key, "aes")
		require.NoError(t, err)
		return cs
	}

	responder := mkPeer("responder", "10.0.0.1/24")
	initiator := mkPeer("initiator", "10.0.0.2/24")
	blockedInitiator := mkPeer("blocked", "10.0.0.3/24")

	hm, conn := newHybridTestManager(t, ca, responder)
	blockedFP, err := blockedInitiator.v2Cert.Fingerprint()
	require.NoError(t, err)
	hm.f.pki.caPool.Load().BlocklistFingerprint(blockedFP)

	via := ViaSender{UdpAddr: netip.MustParseAddrPort("192.0.2.2:4242")}

	// Pre-build all msg1 packets before filling the table so young entries stay well within kemResponderGrace.
	answeredMsg1, _ := hybridMsg1WithIndex(t, ca, initiator, 700)
	blockedMsg1, _ := hybridMsg1WithIndex(t, ca, blockedInitiator, 701)
	freshMsg1, _ := hybridMsg1WithIndex(t, ca, initiator, 703)
	malformedMsg1 := header.Encode(make([]byte, header.Len+32), header.Version, header.Handshake, header.HandshakeIX1MLKEM, 0, 1)

	// Admit one real responder, then fill the remaining global slots with young entries.
	hm.kem.handleMsg1(via, answeredMsg1, inboundInfo{validated: true, fragID: 700})
	require.NotEmpty(t, conn.take())
	answered := onlyResponder(hm)
	require.NotNil(t, answered)

	now := time.Now()
	for i := 1; i < DefaultHandshakeMaxPendingResponders; i++ {
		addTestResponder(hm, &kemResponder{
			localIndex:  uint32(100000 + i),
			remoteIndex: uint32(200000 + i),
			created:     now,
		})
	}
	require.Equal(t, DefaultHandshakeMaxPendingResponders, pendingResponders(hm))
	require.True(t, hm.kem.respondersFull(now))

	beforeGlobal := hm.metricRejectedRespondersFull.Count()
	beforeBlocklisted := hm.metricRejectedBlocklisted.Count()
	beforeEvicted := hm.metricRespondersEvicted.Count()

	// Repeat of an already-answered msg1 still gets msg2 resent even while the table is full of young entries.
	hm.kem.handleMsg1(via, answeredMsg1, inboundInfo{validated: true, fragID: 700})
	assert.NotEmpty(t, conn.take(), "repeat of already-answered msg1 must still draw msg2 while full")
	assert.Zero(t, hm.metricRejectedRespondersFull.Count()-beforeGlobal)
	assert.Equal(t, DefaultHandshakeMaxPendingResponders, pendingResponders(hm))
	assert.Equal(t, DefaultHandshakeMaxPendingResponders, pendingIndexes(hm))

	// A msg1 with a blocklisted cert is rejected before ProcessPacket: responders_full increments, blocklisted does not.
	hm.kem.handleMsg1(via, blockedMsg1, inboundInfo{validated: true, fragID: 701})
	assert.Empty(t, conn.take())
	assert.Equal(t, int64(1), hm.metricRejectedRespondersFull.Count()-beforeGlobal)
	assert.Zero(t, hm.metricRejectedBlocklisted.Count()-beforeBlocklisted)
	assert.Equal(t, DefaultHandshakeMaxPendingResponders, pendingResponders(hm))
	assert.Equal(t, DefaultHandshakeMaxPendingResponders, pendingIndexes(hm))

	// A malformed msg1 payload is likewise rejected by the pre-check before ProcessPacket.
	hm.kem.handleMsg1(via, malformedMsg1, inboundInfo{validated: true, fragID: 702})
	assert.Empty(t, conn.take())
	assert.Equal(t, int64(2), hm.metricRejectedRespondersFull.Count()-beforeGlobal)
	assert.Zero(t, hm.metricRejectedBlocklisted.Count()-beforeBlocklisted)

	// A valid msg1 is rejected before reading cert state, running crypto, or reserving an index.
	// Clearing the responder's cert state proves handleMsg1 returned before getCertState / NewMachine / reserveIndex.
	hm.f.pki.cs.Store(&CertState{})
	hm.kem.handleMsg1(via, freshMsg1, inboundInfo{validated: true, fragID: 703})
	hm.f.pki.cs.Store(responder)
	assert.Empty(t, conn.take())
	assert.Equal(t, int64(3), hm.metricRejectedRespondersFull.Count()-beforeGlobal)
	assert.Equal(t, DefaultHandshakeMaxPendingResponders, pendingResponders(hm))
	assert.Equal(t, DefaultHandshakeMaxPendingResponders, pendingIndexes(hm))
	assert.Equal(t, kemResponderPending, answered.state.Load())

	// Once the oldest entry passes kemResponderGrace, the pre-check lets msg1 proceed to ProcessPacket.
	answered.created = time.Now().Add(-2 * kemResponderGrace)
	assert.False(t, hm.kem.respondersFull(time.Now()))

	hm.kem.handleMsg1(via, blockedMsg1, inboundInfo{validated: true, fragID: 701})
	assert.Empty(t, conn.take())
	assert.Equal(t, int64(3), hm.metricRejectedRespondersFull.Count()-beforeGlobal)
	assert.Equal(t, int64(1), hm.metricRejectedBlocklisted.Count()-beforeBlocklisted)
	assert.Equal(t, kemResponderPending, answered.state.Load(), "failed ProcessPacket must not evict oldest")

	hm.kem.handleMsg1(via, freshMsg1, inboundInfo{validated: true, fragID: 703})
	assert.NotEmpty(t, conn.take(), "valid msg1 proceeds and evicts oldest once grace elapses")
	assert.Equal(t, int64(3), hm.metricRejectedRespondersFull.Count()-beforeGlobal)
	assert.Equal(t, int64(1), hm.metricRespondersEvicted.Count()-beforeEvicted)
	assert.Equal(t, kemResponderGone, answered.state.Load())
	assert.Nil(t, hm.kem.pending(answered.localIndex))
	assert.Equal(t, DefaultHandshakeMaxPendingResponders, pendingResponders(hm))
	assert.Equal(t, DefaultHandshakeMaxPendingResponders, pendingIndexes(hm))
	checkKEMInvariants(t, hm)
}

// Each CA-verified peer is capped to max_responders_per_peer pending responders regardless of source IP, so one
// certificate cannot crowd out other peers. Repeats of already-answered msg1s still draw msg2 while at cap, and
// once a peer's oldest pending responder passes kemResponderGrace it makes room for a newer msg1 from that peer
// without touching another peer's even older responder.
func TestHybridResponderPerPeerCap(t *testing.T) {
	ca, _, caKey, _ := cert_test.NewTestCaCert(cert.Version2, cert.Curve_Ed25519_MLKEM768_MLDSA65, time.Time{}, time.Time{}, nil, nil, nil)
	mkPeer := func(name, network string) *CertState {
		c, _, keyPEM, _ := cert_test.NewTestCert(cert.Version2, cert.Curve_Ed25519_MLKEM768_MLDSA65, ca, caKey, name, time.Time{}, time.Time{}, []netip.Prefix{netip.MustParsePrefix(network)}, nil, nil)
		key, _, curve, err := cert.UnmarshalPrivateKeyFromPEM(keyPEM)
		require.NoError(t, err)
		cs, err := newCertState(cert.Version2, nil, c, false, curve, key, "aes")
		require.NoError(t, err)
		return cs
	}

	responder := mkPeer("responder", "10.0.0.1/24")
	peerA := mkPeer("peerA", "10.0.0.2/24")
	peerB := mkPeer("peerB", "10.0.0.3/24")
	hm, conn := newHybridTestManager(t, ca, responder)

	ipv6From := func(subnet byte) ViaSender {
		addr := netip.AddrFrom16([16]byte{0x20, 0x01, 0x0d, 0xb8, 0, subnet, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1})
		return ViaSender{UdpAddr: netip.AddrPortFrom(addr, 4242)}
	}

	// Start with an older pending responder for peerB so we can verify peerA never evicts it.
	peerBMsg1, _ := hybridMsg1WithIndex(t, ca, peerB, 500)
	hm.kem.handleMsg1(ipv6From(100), peerBMsg1, inboundInfo{validated: true, fragID: 500})
	require.NotEmpty(t, conn.take())
	peerBFirst := onlyResponder(hm)
	require.NotNil(t, peerBFirst)
	peerBFirst.created = time.Now().Add(-3 * kemResponderGrace)

	// peerA fills its per-peer quota using distinct IPv6 /64 source addresses.
	var peerAFirstMsg1 []byte
	var peerAFirst *kemResponder
	for i := range DefaultHandshakeMaxRespondersPerPeer {
		idx := uint32(1000 + i)
		msg1, _ := hybridMsg1WithIndex(t, ca, peerA, idx)
		hm.kem.handleMsg1(ipv6From(byte(i+1)), msg1, inboundInfo{validated: true, fragID: idx})
		require.NotEmpty(t, conn.take(), "msg1 %d for peerA should be admitted", i)
		if i == 0 {
			peerAFirstMsg1 = msg1
			hm.kem.mu.RLock()
			peerAFirst = hm.kem.responders.newest
			hm.kem.mu.RUnlock()
		}
	}
	require.Equal(t, 1+DefaultHandshakeMaxRespondersPerPeer, pendingResponders(hm))
	checkKEMInvariants(t, hm)

	// Another distinct msg1 from peerA (from yet another /64) is turned away while all of peerA's are young.
	beforePeer := hm.metricRejectedPeerRespondersFull.Count()
	beforeGlobal := hm.metricRejectedRespondersFull.Count()
	beforeEvicted := hm.metricRespondersEvicted.Count()
	beforePeerEvicted := hm.metricRespondersPeerEvicted.Count()
	extraIdx := uint32(2000)
	extraMsg1, _ := hybridMsg1WithIndex(t, ca, peerA, extraIdx)
	hm.kem.handleMsg1(ipv6From(50), extraMsg1, inboundInfo{validated: true, fragID: extraIdx})
	assert.Empty(t, conn.take(), "peerA is at its per-peer cap with all young entries")
	assert.Equal(t, 1+DefaultHandshakeMaxRespondersPerPeer, pendingResponders(hm))
	assert.Equal(t, 1+DefaultHandshakeMaxRespondersPerPeer, pendingIndexes(hm), "rejected msg1 returns its reserved index")
	assert.Equal(t, kemResponderPending, peerBFirst.state.Load(), "peerB's older responder is untouched")
	assert.Equal(t, int64(1), hm.metricRejectedPeerRespondersFull.Count()-beforePeer)
	assert.Zero(t, hm.metricRejectedRespondersFull.Count()-beforeGlobal)
	assert.Zero(t, hm.metricRespondersEvicted.Count()-beforeEvicted)
	assert.Zero(t, hm.metricRespondersPeerEvicted.Count()-beforePeerEvicted)
	checkKEMInvariants(t, hm)

	// A repeat of an already-answered msg1 from peerA still gets msg2 resent while at cap.
	hm.kem.handleMsg1(ipv6From(1), peerAFirstMsg1, inboundInfo{validated: true, fragID: 1000})
	assert.NotEmpty(t, conn.take(), "retransmit of an answered msg1 still draws msg2")
	assert.Equal(t, 1+DefaultHandshakeMaxRespondersPerPeer, pendingResponders(hm))

	// A different peer (peerB) is unaffected and can still be admitted freely.
	peerBSecondMsg1, _ := hybridMsg1WithIndex(t, ca, peerB, 501)
	hm.kem.handleMsg1(ipv6From(101), peerBSecondMsg1, inboundInfo{validated: true, fragID: 501})
	assert.NotEmpty(t, conn.take(), "peerB is under its own cap")
	assert.Equal(t, 2+DefaultHandshakeMaxRespondersPerPeer, pendingResponders(hm))
	checkKEMInvariants(t, hm)

	// Once peerA's oldest responder passes grace, a new msg1 from peerA evicts peerA's oldest (not peerB's even older one).
	peerAFirst.created = time.Now().Add(-2 * kemResponderGrace)
	hm.kem.handleMsg1(ipv6From(51), extraMsg1, inboundInfo{validated: true, fragID: extraIdx})
	assert.NotEmpty(t, conn.take(), "peerA's oldest entry past grace makes room")
	assert.Equal(t, 2+DefaultHandshakeMaxRespondersPerPeer, pendingResponders(hm))
	assert.Equal(t, 2+DefaultHandshakeMaxRespondersPerPeer, pendingIndexes(hm))
	assert.Equal(t, kemResponderGone, peerAFirst.state.Load())
	assert.Nil(t, hm.kem.pending(peerAFirst.localIndex), "evicted responder frees its index")
	assert.Equal(t, kemResponderPending, peerBFirst.state.Load(), "peerB's older responder is still untouched")
	assert.Equal(t, int64(1), hm.metricRejectedPeerRespondersFull.Count()-beforePeer)
	assert.Zero(t, hm.metricRejectedRespondersFull.Count()-beforeGlobal)
	assert.Zero(t, hm.metricRespondersEvicted.Count()-beforeEvicted)
	assert.Equal(t, int64(1), hm.metricRespondersPeerEvicted.Count()-beforePeerEvicted)
	checkKEMInvariants(t, hm)

	// Expiring all responders cleans perPeer back to empty and counts them.
	beforeExpired := hm.metricRespondersExpired.Count()
	hm.kem.expire(time.Now().Add(time.Hour))
	assert.Zero(t, pendingResponders(hm))
	assert.Zero(t, pendingIndexes(hm))
	assert.Equal(t, int64(2+DefaultHandshakeMaxRespondersPerPeer), hm.metricRespondersExpired.Count()-beforeExpired)
	checkKEMInvariants(t, hm)
}

// A lighthouse answering has a handshake send msg1 at once, then only to the addresses it had not heard of, and
// costs it no try: however often it answers, the handshake keeps its tries and its pace.
func TestHybridTriggerSendsToNewRemotesOnly(t *testing.T) {
	ca, _, initCS := newHybridPeers(t)
	hm, conn := newHybridTestManager(t, ca, initCS)
	respAddr := netip.MustParseAddr("10.0.0.3")
	first := netip.MustParseAddrPort("192.0.2.1:4242")
	second := netip.MustParseAddrPort("192.0.2.2:4242")
	rl := hm.lightHouse.QueryCache([]netip.Addr{respAddr})

	hm.StartHandshake(respAddr, nil)
	hs := hm.kem.initiator(respAddr)
	require.NotNil(t, hs)
	require.Equal(t, kemIdle, hs.phase)

	hm.kem.trigger(respAddr)
	assert.Equal(t, kemAwaitMsg2, hs.phase, "msg1 is written")
	assert.Empty(t, conn.takeAddrs(), "with nowhere to go yet")

	rl.LearnRemote(respAddr, first)
	hm.kem.trigger(respAddr)
	assert.Equal(t, []netip.AddrPort{first}, uniqueAddrs(conn.takeAddrs()))
	hm.kem.trigger(respAddr)
	assert.Empty(t, conn.takeAddrs(), "nothing new, nothing sent")

	rl.LearnRemote(netip.MustParseAddr("10.0.0.254"), second)
	hm.kem.trigger(respAddr)
	assert.Equal(t, []netip.AddrPort{second}, uniqueAddrs(conn.takeAddrs()), "only the address that is new")

	assert.Zero(t, hs.counter, "none of that was a try")
	assert.Equal(t, 1, testCountTimerWheelEntries(hm.kem.retryTimer), "and the first try is still when it was")

	hm.kem.retry(kemRetry{hs: hs, timer: hs.timer})
	assert.ElementsMatch(t, []netip.AddrPort{first, second}, uniqueAddrs(conn.takeAddrs()), "a try goes to all of them")
	assert.Equal(t, int64(1), hs.counter)
}

func newFuzzRelayVia(hm *HandshakeManager, peerAddr netip.Addr) ViaSender {
	var k [32]byte
	cs := noise.NewCipherSuite(noise.DH25519, noise.CipherAESGCM, noise.HashSHA256)
	c := noiseutil.NewCipherState(noise.UnsafeNewCipherState(cs, k, 1), noiseutil.CipherAESGCM)
	relayVpn := netip.MustParseAddr("10.0.0.254")
	relayAddr := netip.MustParseAddrPort("198.51.100.254:4242")
	relayHI := &HostInfo{
		localIndexId:  7001,
		remoteIndexId: 7002,
		vpnAddrs:      []netip.Addr{relayVpn},
		remotes:       NewRemoteList([]netip.Addr{relayVpn}, nil),
		relayState: RelayState{
			relayForByAddr: map[netip.Addr]*Relay{},
			relayForByIdx:  map[uint32]*Relay{},
		},
		ConnectionState: &ConnectionState{
			eKey:   c,
			dKey:   c,
			window: NewBits(16),
		},
	}
	relayHI.remote.Store(&relayAddr)
	relay := &Relay{
		LocalIndex:  55,
		RemoteIndex: 66,
		PeerAddr:    peerAddr,
		Type:        ForwardingType,
		State:       Established,
	}
	relayHI.relayState.InsertRelay(peerAddr, relay.LocalIndex, relay)
	return ViaSender{
		UdpAddr:   relayAddr,
		IsRelayed: true,
		relayHI:   relayHI,
		relay:     relay,
	}
}

func newFuzzHybridManager(tb testing.TB, pool *cert.CAPool, cs *CertState) (*HandshakeManager, *fragRecordingConn) {
	tb.Helper()
	l := slog.New(slog.DiscardHandler)
	conn := &fragRecordingConn{}
	cfg := defaultHandshakeConfig
	// Keep repairDelay 0 so fuzz iterations send repairs inline without waiting on timers.
	cfg.repairDelay = 0
	lh := newTestLighthouse()
	lh.remoteAllowList.Store(&RemoteAllowList{})
	hostMap := newHostMap(l)
	hostMap.preferredRanges.Store(&[]netip.Prefix{})
	hm := NewHandshakeManager(l, hostMap, lh, conn, cfg)

	p := &PKI{}
	p.cs.Store(cs)
	p.caPool.Store(pool)

	hm.f = &Interface{
		ctx:                 context.Background(),
		handshakeManager:    hm,
		outside:             conn,
		messageMetrics:      newMessageMetricsOnlyRecvError(),
		metricHandshakes:    metrics.NilHistogram{},
		cachedPacketMetrics: &cachedPacketMetrics{sent: metrics.NilCounter{}, dropped: metrics.NilCounter{}},
		pki:                 p,
		l:                   l,
		lightHouse:          lh,
		hostMap:             hostMap,
		myVpnAddrsTable:     cs.myVpnAddrsTable,
		myVpnNetworksTable:  cs.myVpnNetworksTable,
		writers:             []udp.Conn{conn},
	}
	hm.f.tryPromoteEvery.Store(defaultPromoteEvery)
	hm.f.reQueryEvery.Store(defaultReQueryEvery)

	conf := config.NewC(l)
	hm.f.relayManager = NewRelayManager(context.Background(), l, hostMap, conf)
	cm, err := newConnectionManagerFromConfig(l, conf, hostMap, NewPunchyFromConfig(l, conf, nil))
	if err != nil {
		tb.Fatalf("newConnectionManagerFromConfig: %v", err)
	}
	hm.f.connectionManager = cm
	hm.f.connectionManager.intf = hm.f

	return hm, conn
}

func assertTunnelsMatch(t *testing.T, initHI, respHI *HostInfo) {
	t.Helper()
	if initHI.ConnectionState == nil || respHI.ConnectionState == nil {
		t.Fatalf("installed tunnel has nil ConnectionState")
	}
	if initHI.remoteIndexId != respHI.localIndexId || respHI.remoteIndexId != initHI.localIndexId {
		t.Fatalf("index mismatch: init=(local=%d remote=%d) resp=(local=%d remote=%d)",
			initHI.localIndexId, initHI.remoteIndexId, respHI.localIndexId, respHI.remoteIndexId)
	}
	nb := make([]byte, 12)
	for _, pair := range [][2]*ConnectionState{
		{initHI.ConnectionState, respHI.ConnectionState},
		{respHI.ConnectionState, initHI.ConnectionState},
	} {
		ct, err := pair[0].eKey.EncryptDanger(nil, nil, []byte("tunnel-check"), 10, nb)
		if err != nil {
			t.Fatalf("EncryptDanger: %v", err)
		}
		pt, err := pair[1].dKey.DecryptDanger(nil, nil, ct, 10, nb)
		if err != nil {
			t.Fatalf("DecryptDanger: %v", err)
		}
		if !bytes.Equal(pt, []byte("tunnel-check")) {
			t.Fatalf("decrypted mismatch: got %q", pt)
		}
	}
}
