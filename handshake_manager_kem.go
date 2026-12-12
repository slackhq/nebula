package nebula

import (
	"errors"
	"net/netip"
	"sync"
	"sync/atomic"
	"time"

	"github.com/slackhq/nebula/handshake/fragment"
	"github.com/slackhq/nebula/header"
)

// kemHandshakeManager runs ix1_mlkem handshakes (header.HandshakeIX1MLKEM), the four message pattern of hybrid curves:
//
//	msg1  initiator -> responder  fragmented, to every remote and relay the responder is known by
//	msg2  responder -> initiator  fragmented, by each path a msg1 came by
//	msg3  initiator -> responder  fragmented, by the path the first msg2 came by
//	msg4  responder -> initiator  one 32-byte packet, by the path msg3 came by
//
// Messages 1-3 always travel as Reed-Solomon fragments (and counter 0 carries cookie replies); msg4 is always one
// unframed packet. The responder proves it holds its key with msg4 and the initiator with msg3, so neither has a tunnel
// before then: the initiator's goes into the main hostmap when msg4 reads, the responder's when msg3 does. Until then
// nothing a peer sent is authenticated, and the rules below follow from that.
//
// Each handshake is a state machine of its own, a kemInitiator or a kemResponder, with its own lock and an explicit
// phase. HandshakeManager.pendingIndexes holds each one under its local index, which is how every message after msg1
// finds its handshake, without a lock. A handshake reads only the message its phase waits for: the counter in the
// header is not authenticated, so all it can do is have a packet dropped.
//
// What an initiator holds is bounded by the tunnels this node asked for. What a responder holds is not ours to
// bound, so it is capped, see kemResponderTable, and counts toward the load that makes senders show a cookie.
//
// Nothing unauthenticated ends a handshake. A msg2 an initiator can not go on from, another host's or a forged one,
// costs it one try and the path it came by, see kemHandshakeManager.restart. A message that does not read at all is
// dropped and the handshake waits on.
type kemHandshakeManager struct {
	hm *HandshakeManager

	// mu guards initiators and responders.
	// Lock order: kemInitiator or kemResponder -> mainHostMap -> mu -> lightHouse -> RemoteList.
	mu         sync.RWMutex
	initiators map[netip.Addr]*kemInitiator
	responders *kemResponderTable
	// indexed counts the initiators holding a local index, for the stats.
	indexed atomic.Int32

	// retryTimer holds the next try of every initiator. An entry is good only for the timer generation it was added
	// under, so one that was rescheduled, or ended, leaves nothing to cancel.
	retryTimer *LockingTimerWheel[kemRetry]

	// repairDelay is handshakes.repair_delay in nanoseconds, updated on reload.
	repairDelay atomic.Int64
	// fragTable reassembles msg1 fragments from senders not yet authenticated, and counts the copies of the ones already answered.
	fragTable *fragment.Table[fragKey, fragSource]
	// cookies asks senders to show they receive at their address, under load or before a big answer.
	cookies *fragCookies
	// repairs holds repair fragments until their delay is up.
	repairs *repairQueue
}

func newKEMHandshakeManager(hm *HandshakeManager) *kemHandshakeManager {
	m := &kemHandshakeManager{
		hm:         hm,
		initiators: map[netip.Addr]*kemInitiator{},
		responders: newKEMResponderTable(hm.config.maxPendingResponders, hm.config.maxRespondersPerPeer),
		retryTimer: NewLockingTimerWheel[kemRetry](hm.config.tryInterval, hsTimeout(hm.config.retries, hm.config.tryInterval)),
		fragTable:  fragment.NewTable[fragKey, fragSource](fragTableConfig),
		cookies:    newFragCookies(time.Now()),
		repairs:    newRepairQueue(),
	}
	m.repairDelay.Store(int64(hm.config.repairDelay))
	return m
}

// tick does what is due every retry interval: the tries of initiators, and the expiry of everything kept for senders
// not yet authenticated.
func (m *kemHandshakeManager) tick(now time.Time) {
	m.nextOutboundTimerTick(now)
	m.expire(now)
}

func (m *kemHandshakeManager) nextOutboundTimerTick(now time.Time) {
	m.retryTimer.Advance(now)
	for {
		r, has := m.retryTimer.Purge()
		if !has {
			break
		}
		m.retry(r)
	}
}

// expire drops what has outlived its time: msg1s still in pieces, pending responders, and the cookie secret.
func (m *kemHandshakeManager) expire(now time.Time) {
	m.fragTable.Expire(now)
	m.cookies.tick(now)
	m.expireResponders(now)
}

// stop ends what outlives a packet or a tick: repairs waiting out their delay.
func (m *kemHandshakeManager) stop() {
	m.repairs.stop()
}

// pending returns the handshake waiting under index, a *kemInitiator or a *kemResponder, or nil if there is none or
// it is not one of ours.
func (m *kemHandshakeManager) pending(index uint32) any {
	owner, _ := m.hm.pendingIndexes.Load(index)
	return owner
}

// reserveIndex picks a local index no tunnel and no pending handshake has and holds it for owner in pendingIndexes,
// from where a message naming it finds owner.
func (m *kemHandshakeManager) reserveIndex(owner any) (uint32, error) {
	hm := m.hm
	// A handshake completing into the main hostmap checks pendingIndexes under the hostmap's write lock, so holding
	// its read lock from the check to the reservation leaves no gap for the same index to be taken twice.
	hm.mainHostMap.RLock()
	defer hm.mainHostMap.RUnlock()
	for range 32 {
		index, err := generateIndex(hm.l)
		if err != nil {
			return 0, err
		}
		if _, inMain := hm.mainHostMap.Indexes[index]; inMain {
			continue
		}
		if _, loaded := hm.pendingIndexes.LoadOrStore(index, owner); loaded {
			continue
		}
		return index, nil
	}
	return 0, errors.New("failed to generate unique localIndexId")
}

// underLoad reports whether senders must show a cookie before anything is kept or computed for them: the msg1 table
// or the pending responders are at least half of what they may be.
func (m *kemHandshakeManager) underLoad() bool {
	return m.fragTable.Load() >= fragCookieLoad ||
		float64(m.responders.n.Load()) >= fragCookieLoad*float64(m.responders.maxPending)
}

// handleIncoming dispatches a header.HandshakeIX1MLKEM packet: counter 0 is a cookie reply, counter 4 is the
// single-packet responder confirmation, and counters 1-3 are fragment packets.
func (m *kemHandshakeManager) handleIncoming(via ViaSender, packet []byte, h *header.H) {
	switch h.MessageCounter {
	case fragCookieCounter:
		m.handleCookie(via, packet, h)
		return
	case 4:
		if hs, ok := m.pending(h.RemoteIndex).(*kemInitiator); ok {
			m.handleMsg4(via, hs, packet, h)
		}
		return
	}

	fh, sym, err := fragment.Parse(packet[header.Len:])
	if err != nil {
		m.hm.l.Debug("dropping malformed handshake fragment", "from", via, "error", err)
		return
	}

	if h.MessageCounter == 1 {
		m.handleMsg1Fragment(via, packet, h, fh, sym)
		return
	}
	switch hs := m.pending(h.RemoteIndex).(type) {
	case *kemResponder:
		if h.MessageCounter == 3 {
			m.handleMsg3Fragment(via, hs, h, fh, sym)
		}
	case *kemInitiator:
		if h.MessageCounter == 2 {
			m.handleMsg2Fragment(via, hs, h, fh, sym)
		}
	case nil:
		// Nothing pending: a tunnel whose msg4 was lost gets it again for a copy of its msg3.
		if h.MessageCounter == 3 {
			m.answerLateMsg3Fragment(via, h, fh, sym, len(packet))
		}
	}
}

// decodeFragments turns a complete assembly into the packet the handshake Machine reads.
func (m *kemHandshakeManager) decodeFragments(via ViaSender, h *header.H, a *fragment.Assembly) ([]byte, bool) {
	pkt, err := a.Decode(make([]byte, header.Len))
	if err != nil {
		m.hm.l.Debug("failed to decode handshake fragments", "from", via, "error", err)
		return nil, false
	}
	return reassembled(h, pkt), true
}

// Control and stats

// initiator returns the handshake this node is making with vpnAddr, or nil.
func (m *kemHandshakeManager) initiator(vpnAddr netip.Addr) *kemInitiator {
	m.mu.RLock()
	defer m.mu.RUnlock()
	return m.initiators[vpnAddr]
}

// pendingHostInfo returns the hostinfo of the handshake this node is making with vpnAddr, or nil.
func (m *kemHandshakeManager) pendingHostInfo(vpnAddr netip.Addr) *HostInfo {
	if hs := m.initiator(vpnAddr); hs != nil {
		return hs.hostinfo
	}
	return nil
}

// copyPending returns a copy of the hostinfo of the handshake this node is making with vpnAddr, or nil.
func (m *kemHandshakeManager) copyPending(vpnAddr netip.Addr) *ControlHostInfo {
	hs := m.initiator(vpnAddr)
	if hs == nil {
		return nil
	}
	hs.Lock()
	defer hs.Unlock()
	if hs.phase == kemEnded {
		return nil
	}
	// The callback of a StartHandshake that finds hs writes its hostinfo under mu.
	m.mu.RLock()
	defer m.mu.RUnlock()
	ch := copyHostInfo(hs.hostinfo, m.hm.mainHostMap.GetPreferredRanges())
	return &ch
}

// indexHostInfo returns a hostinfo for the handshake pending under index, or nil.
func (m *kemHandshakeManager) indexHostInfo(index uint32) *HostInfo {
	switch hs := m.pending(index).(type) {
	case *kemInitiator:
		return hs.hostinfo
	case *kemResponder:
		if hs.state.Load() == kemResponderPending {
			return hs.snapshotHostInfo()
		}
	}
	return nil
}

func (m *kemHandshakeManager) forEachVpnAddr(f controlEach) {
	for _, hs := range m.copyInitiators() {
		hs.Lock()
		if hs.phase != kemEnded {
			f(hs.hostinfo)
		}
		hs.Unlock()
	}
}

func (m *kemHandshakeManager) forEachIndex(f controlEach) {
	for _, hs := range m.copyInitiators() {
		hs.Lock()
		if hs.phase != kemEnded && hs.hostinfo.localIndexId != 0 {
			f(hs.hostinfo)
		}
		hs.Unlock()
	}

	m.mu.RLock()
	defer m.mu.RUnlock()
	for pr := m.responders.oldest; pr != nil; pr = pr.newer {
		f(pr.snapshotHostInfo())
	}
}

// copyInitiators returns the initiators as they are now. A handshake is locked before mu, so they can not be visited
// under it.
func (m *kemHandshakeManager) copyInitiators() []*kemInitiator {
	m.mu.RLock()
	defer m.mu.RUnlock()
	out := make([]*kemInitiator, 0, len(m.initiators))
	for _, hs := range m.initiators {
		out = append(out, hs)
	}
	return out
}

func (m *kemHandshakeManager) pendingHostsLen() int {
	m.mu.RLock()
	defer m.mu.RUnlock()
	return len(m.initiators)
}

func (m *kemHandshakeManager) pendingIndexesLen() int {
	return int(m.indexed.Load() + m.responders.n.Load())
}
