package nebula

import (
	"net/netip"
	"slices"
	"testing"
	"time"

	"github.com/rcrowley/go-metrics"
	"github.com/slackhq/nebula/cert"
	"github.com/slackhq/nebula/cert_test"
	"github.com/slackhq/nebula/config"
	"github.com/slackhq/nebula/handshake/fragment"
	"github.com/slackhq/nebula/header"
	"github.com/slackhq/nebula/test"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// addTestResponder puts pr in hm's table as a responder that answered a msg1 and waits for msg3.
func addTestResponder(hm *HandshakeManager, pr *kemResponder) {
	if pr.created.IsZero() {
		pr.created = time.Now()
	}
	pr.state.Store(kemResponderPending)
	hm.pendingIndexes.Store(pr.localIndex, pr)
	hm.kem.mu.Lock()
	hm.kem.responders.add(pr)
	hm.kem.mu.Unlock()
}

// addTestInitiator makes hs the handshake hm is making with its vpnAddr, found by its index if it has one.
func addTestInitiator(hm *HandshakeManager, hs *kemInitiator) {
	hm.kem.mu.Lock()
	hm.kem.initiators[hs.vpnAddr] = hs
	hm.kem.mu.Unlock()
	if index := hs.hostinfo.localIndexId; index != 0 {
		hm.pendingIndexes.Store(index, hs)
		hm.kem.indexed.Add(1)
	}
}

// testInitiator is a handshake with vpnAddr that has done nothing yet.
func testInitiator(hm *HandshakeManager, vpnAddr netip.Addr) *kemInitiator {
	return &kemInitiator{
		HandshakeHostInfo: HandshakeHostInfo{
			hostinfo:  newOutboundHostInfo(vpnAddr, hm.lightHouse.QueryCache([]netip.Addr{vpnAddr})),
			startTime: time.Now(),
		},
		vpnAddr:   vpnAddr,
		cookieTry: -1,
	}
}

// pendingResponders is how many responders of hm wait for msg3.
func pendingResponders(hm *HandshakeManager) int {
	return int(hm.kem.responders.n.Load())
}

// pendingIndexes is how many indexes hm's pending handshakes hold.
func pendingIndexes(hm *HandshakeManager) int {
	return hm.ix.pendingIndexesLen() + hm.kem.pendingIndexesLen()
}

// onlyResponder returns the one pending responder of hm.
func onlyResponder(hm *HandshakeManager) *kemResponder {
	hm.kem.mu.RLock()
	defer hm.kem.mu.RUnlock()
	return hm.kem.responders.oldest
}

// checkKEMInvariants fails the test if what hm holds for its pending ix1_mlkem handshakes does not agree with itself:
// the responder table with its list and its count, each handshake with its phase and its index, and
// pendingIndexes with all of them, so an index that leaked shows. It reads handshakes without their locks, so nothing
// else may be running.
func checkKEMInvariants(t testing.TB, hm *HandshakeManager) {
	t.Helper()
	m := hm.kem
	m.mu.RLock()
	defer m.mu.RUnlock()

	responders := 0
	perPeer := map[kemPeerKey]int{}
	var older *kemResponder
	for pr := m.responders.oldest; pr != nil; pr = pr.newer {
		responders++
		perPeer[pr.peerKey]++
		if pr.older != older {
			t.Fatalf("responder %d is not linked to the one before it", pr.localIndex)
		}
		if older != nil && pr.created.Before(older.created) {
			t.Fatalf("responder %d is older than the one before it", pr.localIndex)
		}
		if pr.state.Load() != kemResponderPending {
			t.Fatalf("responder %d is in the table in state %d", pr.localIndex, pr.state.Load())
		}
		if m.pending(pr.localIndex) != pr {
			t.Fatalf("responder %d is not found by its index", pr.localIndex)
		}
		if !slices.Contains(m.responders.byInitiator[pr.remoteIndex], pr) {
			t.Fatalf("responder %d is not found by its initiator's index", pr.localIndex)
		}
		older = pr
	}
	if m.responders.newest != older {
		t.Fatal("the newest responder does not end the list")
	}
	if n := int(m.responders.n.Load()); n != responders {
		t.Fatalf("%d responders counted, %d listed", n, responders)
	}
	byInitiator := 0
	for _, list := range m.responders.byInitiator {
		byInitiator += len(list)
	}
	if byInitiator != responders {
		t.Fatalf("%d responders by initiator, %d listed", byInitiator, responders)
	}
	if len(m.responders.perPeer) != len(perPeer) {
		t.Fatalf("%d peers counted, %d listed", len(m.responders.perPeer), len(perPeer))
	}
	for k, want := range perPeer {
		if got := m.responders.perPeer[k]; got != want {
			t.Fatalf("peer %v has %d responders counted, %d listed", k, got, want)
		}
	}

	indexed := 0
	for addr, hs := range m.initiators {
		if hs.vpnAddr != addr {
			t.Fatalf("the handshake with %s is kept as the one with %s", hs.vpnAddr, addr)
		}
		index := hs.hostinfo.localIndexId
		sending := hs.phase == kemAwaitMsg2 || hs.phase == kemAwaitMsg4
		if hs.phase == kemEnded || sending != (index != 0) || sending != (hs.flight != nil) || sending != (hs.machine != nil) {
			t.Fatalf("the handshake with %s is in phase %d with index %d, flight %v, machine %v",
				addr, hs.phase, index, hs.flight != nil, hs.machine != nil)
		}
		if index != 0 {
			indexed++
			if m.pending(index) != hs {
				t.Fatalf("the handshake with %s is not found by its index", addr)
			}
		}
	}
	if n := int(m.indexed.Load()); n != indexed {
		t.Fatalf("%d initiators counted as holding an index, %d do", n, indexed)
	}

	held := 0
	hm.pendingIndexes.Range(func(_, owner any) bool {
		switch owner.(type) {
		case *kemInitiator, *kemResponder:
			held++
		}
		return true
	})
	if held != responders+indexed {
		t.Fatalf("%d indexes are held for %d responders and %d initiators", held, responders, indexed)
	}
}

// The pending responders whose msg3 never came are dropped, oldest first, and no others.
// Expiry includes retries*tryInterval of timer wheel slack so a responder does not expire before
// an initiator's final msg3 retry arrives.
func TestRespondersExpire(t *testing.T) {
	hm, _ := newFragTestManager(t)
	now := time.Now()
	nominal := hsTimeout(hm.config.retries, hm.config.tryInterval)
	wheelSlack := time.Duration(hm.config.retries) * hm.config.tryInterval
	timeout := nominal + wheelSlack

	old := &kemResponder{localIndex: 1, remoteIndex: 11, created: now.Add(-timeout - time.Second)}
	older := &kemResponder{localIndex: 3, remoteIndex: 11, created: old.created.Add(-time.Second)}
	young := &kemResponder{localIndex: 2, remoteIndex: 12, created: now}
	addTestResponder(hm, older)
	addTestResponder(hm, old)
	addTestResponder(hm, young)
	checkKEMInvariants(t, hm)

	pendingGauge := metrics.GetOrRegisterGauge("handshake_manager.pending_responders", nil)
	hm.EmitStats()
	assert.Equal(t, int64(3), pendingGauge.Value())

	expiredBefore := hm.metricRespondersExpired.Count()
	hm.kem.expire(now)
	assert.Equal(t, kemResponderGone, old.state.Load())
	assert.Equal(t, kemResponderGone, older.state.Load())
	assert.Nil(t, hm.kem.pending(1), "an expired responder gives up its index")
	assert.Equal(t, kemResponderPending, young.state.Load())
	assert.Same(t, young, hm.kem.pending(2))
	assert.Equal(t, 1, pendingResponders(hm))
	assert.Equal(t, 1, pendingIndexes(hm))
	assert.Equal(t, int64(2), hm.metricRespondersExpired.Count()-expiredBefore)
	hm.EmitStats()
	assert.Equal(t, int64(1), pendingGauge.Value())
	checkKEMInvariants(t, hm)

	// Surviving past nominal hsTimeout and right at the wheel-slack deadline.
	hm.kem.expire(now.Add(nominal + time.Millisecond))
	assert.Equal(t, 1, pendingResponders(hm), "pending responder should survive past nominal hsTimeout")
	hm.kem.expire(now.Add(timeout))
	assert.Equal(t, 1, pendingResponders(hm), "pending responder should still be alive at exact deadline")

	// Expiring once wheel slack has elapsed.
	hm.kem.expire(now.Add(timeout + time.Nanosecond))
	assert.Zero(t, pendingResponders(hm))
	assert.Zero(t, pendingIndexes(hm))
	assert.Equal(t, int64(3), hm.metricRespondersExpired.Count()-expiredBefore)
	hm.EmitStats()
	assert.Zero(t, pendingGauge.Value())
	checkKEMInvariants(t, hm)
}

// Responders waiting for msg3 are load as msg1s in pieces are: once half of what may wait does, a sender shows a
// cookie before anything is kept or computed for it.
func TestCookieWhenRespondersBusy(t *testing.T) {
	hm, conn := newFragTestManager(t)
	via := ViaSender{UdpAddr: netip.MustParseAddrPort("192.0.2.1:4242")}
	waiting := make([]*kemResponder, DefaultHandshakeMaxPendingResponders/2)
	for i := range waiting {
		waiting[i] = &kemResponder{localIndex: uint32(100000 + i), remoteIndex: uint32(200000 + i)}
		addTestResponder(hm, waiting[i])
	}
	require.True(t, hm.kem.underLoad())

	p, h := msg1Fragment(t, 7, nil)
	hm.kem.handleIncoming(via, p, h)
	sent := conn.take()
	require.Len(t, sent, 1, "a cookie reply")
	require.Len(t, sent[0], fragCookieReplyLen)
	assert.Zero(t, hm.kem.fragTable.Len(), "and no state")
	var cookie fragment.Cookie
	copy(cookie[:], sent[0][header.Len:])

	p, h = msg1Fragment(t, 7, &cookie)
	hm.kem.handleIncoming(via, p, h)
	assert.Empty(t, conn.take())
	assert.Equal(t, 1, hm.kem.fragTable.Len(), "the cookie gets the fragment in")

	hm.kem.removeResponder(waiting[0])
	require.False(t, hm.kem.underLoad())
	p, h = msg1Fragment(t, 8, nil)
	hm.kem.handleIncoming(via, p, h)
	assert.Empty(t, conn.take(), "below half, no cookie is asked for")
	assert.Equal(t, 2, hm.kem.fragTable.Len())
}

// When both the global table and a peer's own cap are full, the peer cannot bypass its per-peer cap by evicting
// another peer's older responder; once its own oldest responder passes grace, that one is evicted instead.
func TestResponderVictimPeerCapBeforeGlobalCap(t *testing.T) {
	ca, _, caKey, _ := cert_test.NewTestCaCert(cert.Version2, cert.Curve_P256, time.Time{}, time.Time{}, nil, nil, nil)
	pool := cert.NewCAPool()
	require.NoError(t, pool.AddCA(ca))
	peerKeyFor := func(name, cidr string) kemPeerKey {
		pfx := netip.MustParsePrefix(cidr)
		c, _, _, _ := cert_test.NewTestCert(cert.Version2, cert.Curve_P256, ca, caKey, name, time.Time{}, time.Time{}, []netip.Prefix{pfx}, nil, nil)
		cc, err := pool.VerifyCertificate(time.Now(), c)
		require.NoError(t, err)
		return kemPeerKeyFor(cc)
	}

	tbl := newKEMResponderTable(DefaultHandshakeMaxPendingResponders, DefaultHandshakeMaxRespondersPerPeer)
	now := time.Now()
	peerA := peerKeyFor("peerA", "10.0.0.2/24")
	peerB := peerKeyFor("peerB", "10.0.0.3/24")
	peerC := peerKeyFor("peerC", "10.0.0.4/24")

	// Fill the table to global capacity: peerB holds the oldest (past grace), peerA holds DefaultHandshakeMaxRespondersPerPeer young ones.
	otherCount := DefaultHandshakeMaxPendingResponders - DefaultHandshakeMaxRespondersPerPeer
	oldestOther := &kemResponder{localIndex: 1, remoteIndex: 1, peerKey: peerB, created: now.Add(-2 * kemResponderGrace)}
	tbl.add(oldestOther)
	for i := 1; i < otherCount; i++ {
		tbl.add(&kemResponder{localIndex: uint32(1 + i), remoteIndex: uint32(1 + i), peerKey: peerB, created: now})
	}
	var oldestA *kemResponder
	for i := range DefaultHandshakeMaxRespondersPerPeer {
		pr := &kemResponder{
			localIndex:  uint32(10000 + i),
			remoteIndex: uint32(10000 + i),
			peerKey:     peerA,
			created:     now,
		}
		if i == 0 {
			oldestA = pr
		}
		tbl.add(pr)
	}
	require.Equal(t, int32(DefaultHandshakeMaxPendingResponders), tbl.n.Load())

	// peerA's own entries are all young: rejected even though oldestOther is past grace.
	evict, peerCap, err := tbl.victim(peerA, now)
	require.ErrorIs(t, err, errPeerRespondersFull)
	assert.True(t, peerCap)
	assert.Nil(t, evict)

	// A third peer under its own cap can evict oldestOther under the global cap.
	evict, peerCap, err = tbl.victim(peerC, now)
	require.NoError(t, err)
	assert.False(t, peerCap)
	assert.Same(t, oldestOther, evict)

	// Once peerA's oldest entry passes grace, peerA evicts its own oldest entry, not oldestOther.
	oldestA.created = now.Add(-kemResponderGrace)
	evict, peerCap, err = tbl.victim(peerA, now)
	require.NoError(t, err)
	assert.True(t, peerCap)
	assert.Same(t, oldestA, evict)
}

func TestResponderLimitsConfig(t *testing.T) {
	c := config.NewC(test.NewLogger())

	maxPending, err := maxPendingRespondersFrom(c)
	require.NoError(t, err)
	assert.Equal(t, DefaultHandshakeMaxPendingResponders, maxPending)

	maxPerPeer, err := maxRespondersPerPeerFrom(c)
	require.NoError(t, err)
	assert.Equal(t, DefaultHandshakeMaxRespondersPerPeer, maxPerPeer)

	require.NoError(t, c.LoadString("handshakes: {max_pending_responders: 2048, max_responders_per_peer: 16}"))
	maxPending, err = maxPendingRespondersFrom(c)
	require.NoError(t, err)
	assert.Equal(t, 2048, maxPending)
	maxPerPeer, err = maxRespondersPerPeerFrom(c)
	require.NoError(t, err)
	assert.Equal(t, 16, maxPerPeer)

	require.NoError(t, c.LoadString("handshakes: {max_pending_responders: 0, max_responders_per_peer: -1}"))
	_, err = maxPendingRespondersFrom(c)
	require.Error(t, err)
	_, err = maxRespondersPerPeerFrom(c)
	require.Error(t, err)

	t.Run("custom limits apply", func(t *testing.T) {
		l := test.NewLogger()
		cfg := defaultHandshakeConfig
		cfg.maxPendingResponders = 20
		cfg.maxRespondersPerPeer = 4
		hm := NewHandshakeManager(l, newHostMap(l), nil, nil, cfg)
		t.Cleanup(hm.kem.stop)

		assert.Equal(t, 20, hm.kem.responders.maxPending)
		assert.Equal(t, 4, hm.kem.responders.maxPerPeer)

		for i := range 9 {
			addTestResponder(hm, &kemResponder{localIndex: uint32(100 + i), remoteIndex: uint32(200 + i)})
		}
		assert.False(t, hm.kem.underLoad(), "9 is below half of max_pending_responders=20")

		addTestResponder(hm, &kemResponder{localIndex: 109, remoteIndex: 209})
		assert.True(t, hm.kem.underLoad(), "10 is half of max_pending_responders=20")
	})
}
