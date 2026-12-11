package nebula

import (
	"net/netip"
	"slices"
	"testing"
	"time"

	"github.com/slackhq/nebula/handshake/fragment"
	"github.com/slackhq/nebula/header"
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
	var older *kemResponder
	for pr := m.responders.oldest; pr != nil; pr = pr.newer {
		responders++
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

	hm.kem.expire(now)
	assert.Equal(t, kemResponderGone, old.state.Load())
	assert.Equal(t, kemResponderGone, older.state.Load())
	assert.Nil(t, hm.kem.pending(1), "an expired responder gives up its index")
	assert.Equal(t, kemResponderPending, young.state.Load())
	assert.Same(t, young, hm.kem.pending(2))
	assert.Equal(t, 1, pendingResponders(hm))
	assert.Equal(t, 1, pendingIndexes(hm))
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
	checkKEMInvariants(t, hm)
}

// Responders waiting for msg3 are load as msg1s in pieces are: once half of what may wait does, a sender shows a
// cookie before anything is kept or computed for it.
func TestCookieWhenRespondersBusy(t *testing.T) {
	hm, conn := newFragTestManager(t)
	via := ViaSender{UdpAddr: netip.MustParseAddrPort("192.0.2.1:4242")}
	waiting := make([]*kemResponder, kemMaxPendingResponders/2)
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
