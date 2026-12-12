package nebula

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"log/slog"
	"math"
	"net/netip"
	"slices"
	"sync"
	"sync/atomic"
	"time"

	"github.com/slackhq/nebula/cert"
	"github.com/slackhq/nebula/config"
	"github.com/slackhq/nebula/handshake"
	"github.com/slackhq/nebula/handshake/fragment"
	"github.com/slackhq/nebula/header"
)

const (
	// kemResponderGrace is how long a pending responder is safe from making room for a newer one: time enough for
	// its msg3 to arrive. When every one of them is that young a new msg1 is dropped instead, and its sender's next
	// try finds room, so more handshakes than fit slow down rather than all push each other out.
	kemResponderGrace = time.Second
)

func maxPendingRespondersFrom(c *config.C) (int, error) {
	v := c.GetInt("handshakes.max_pending_responders", DefaultHandshakeMaxPendingResponders)
	if v <= 0 || v > math.MaxInt32 {
		return 0, fmt.Errorf("handshakes.max_pending_responders must be between 1 and %d, got: %d", math.MaxInt32, v)
	}
	return v, nil
}

func maxRespondersPerPeerFrom(c *config.C) (int, error) {
	v := c.GetInt("handshakes.max_responders_per_peer", DefaultHandshakeMaxRespondersPerPeer)
	if v <= 0 || v > math.MaxInt32 {
		return 0, fmt.Errorf("handshakes.max_responders_per_peer must be between 1 and %d, got: %d", math.MaxInt32, v)
	}
	return v, nil
}

// kemPeerKey identifies the CA-verified peer a pending responder counts against for max_responders_per_peer.
// Keying is isolated to this type and kemPeerKeyFor so the certificate attribute used (e.g., primary VPN address,
// fingerprint, or name) can be changed in one place.
type kemPeerKey netip.Addr

// kemPeerKeyFor derives the pending-responder quota key from a validated peer certificate.
func kemPeerKeyFor(remoteCert *cert.CachedCertificate) kemPeerKey {
	return kemPeerKey(remoteCert.Certificate.Networks()[0].Addr())
}

const (
	// kemResponderNew is being made from a msg1 and is not in the table yet, though its index is reserved.
	kemResponderNew uint32 = iota
	// kemResponderPending answered a msg1 and waits for msg3.
	kemResponderPending
	// kemResponderGone completed, expired, made room or failed, and is out of the table. Nothing leaves this state.
	kemResponderGone
)

// errResponderGone is a responder that left the table while its msg3 was being read.
var errResponderGone = errors.New("pending responder is gone")

// kemResponder is the answer to one msg1, waiting for the msg3 that proves its sender holds the key of the
// certificate msg1 showed. Until then the sender gets nothing but msg2: no HostInfo, no entry in a RemoteList, no
// place in the main hostmap.
type kemResponder struct {
	// Mutex guards machine and msg3. It is held from before the responder's index is reserved until the responder
	// is in the table, so whatever finds the responder by its index finds it whole.
	sync.Mutex
	machine *handshake.Machine
	msg3    fragSlot

	// state is one of kemResponderNew, kemResponderPending and kemResponderGone. It changes under
	// kemHandshakeManager.mu once the responder is in the table.
	state atomic.Uint32

	// These are set before the responder is in the table, created as it goes in, and do not change.
	created       time.Time
	localIndex    uint32
	remoteIndex   uint32 // the initiator's index, the FragID of its fragments
	handshakeTime uint64
	vpnAddrs      []netip.Addr
	peerKey       kemPeerKey // quota key derived from the peer's CA-verified certificate
	from          ViaSender  // where the msg1 came from, for display: the tunnel's remote is where msg3 comes from
	msg1          []byte     // the initiator's msg1 without its header, to recognise copies of it by
	msg2          []byte     // the answer as one packet, sent again for every copy

	// nextSymbol is the first msg2 symbol not sent yet, so each send offers the initiator fresh ones.
	nextSymbol atomic.Uint32

	// older and newer link the table's responders by age. Guarded by kemHandshakeManager.mu.
	older, newer *kemResponder
}

func (pr *kemResponder) wantsRepair() bool {
	return pr.state.Load() == kemResponderPending
}

// snapshotHostInfo makes a HostInfo to show a pending responder as, for the control API. It is nothing the hostmap
// or the lighthouse know of.
func (pr *kemResponder) snapshotHostInfo() *HostInfo {
	hi := &HostInfo{
		localIndexId:      pr.localIndex,
		remoteIndexId:     pr.remoteIndex,
		lastHandshakeTime: pr.handshakeTime,
		vpnAddrs:          pr.vpnAddrs,
	}
	if !pr.from.IsRelayed && pr.from.UdpAddr.IsValid() {
		addr := pr.from.UdpAddr
		hi.remote.Store(&addr)
	}
	return hi
}

// kemResponderTable holds the pending responders, bounded globally by maxPending and per peerKey by maxPerPeer,
// ordered by age. Its maps and list links are guarded by kemHandshakeManager.mu.
type kemResponderTable struct {
	// byInitiator finds the responders that answered an initiator's index, to recognise copies of its msg1 before
	// anything is computed for them. Two initiators may pick the same index, so there can be several.
	byInitiator map[uint32][]*kemResponder
	// perPeer counts pending responders by peerKey, to enforce maxPerPeer.
	perPeer map[kemPeerKey]int
	// oldest and newest end the list of every responder by age, which is also the order they expire in.
	oldest, newest *kemResponder
	// n is how many there are, readable without the lock.
	n atomic.Int32
	// maxPending and maxPerPeer are the caps configured at startup (handshakes.max_pending_responders and
	// handshakes.max_responders_per_peer).
	// TODO: consider making these reloadable (ensuring excess entries drain down when limits shrink).
	maxPending int
	maxPerPeer int
}

func newKEMResponderTable(maxPending, maxPerPeer int) *kemResponderTable {
	if maxPending <= 0 {
		maxPending = DefaultHandshakeMaxPendingResponders
	}
	if maxPerPeer <= 0 {
		maxPerPeer = DefaultHandshakeMaxRespondersPerPeer
	}
	return &kemResponderTable{
		byInitiator: map[uint32][]*kemResponder{},
		perPeer:     map[kemPeerKey]int{},
		maxPending:  maxPending,
		maxPerPeer:  maxPerPeer,
	}
}

func (t *kemResponderTable) add(pr *kemResponder) {
	t.byInitiator[pr.remoteIndex] = append(t.byInitiator[pr.remoteIndex], pr)
	t.perPeer[pr.peerKey]++
	pr.older = t.newest
	if t.newest != nil {
		t.newest.newer = pr
	} else {
		t.oldest = pr
	}
	t.newest = pr
	t.n.Add(1)
}

func (t *kemResponderTable) remove(pr *kemResponder) {
	if list := slices.DeleteFunc(t.byInitiator[pr.remoteIndex], func(o *kemResponder) bool { return o == pr }); len(list) > 0 {
		t.byInitiator[pr.remoteIndex] = list
	} else {
		delete(t.byInitiator, pr.remoteIndex)
	}
	if len(t.byInitiator) == 0 {
		// A map never gives back the room it grew to.
		t.byInitiator = map[uint32][]*kemResponder{}
	}

	if n := t.perPeer[pr.peerKey] - 1; n > 0 {
		t.perPeer[pr.peerKey] = n
	} else {
		delete(t.perPeer, pr.peerKey)
	}
	if len(t.perPeer) == 0 {
		t.perPeer = map[kemPeerKey]int{}
	}

	if pr.older != nil {
		pr.older.newer = pr.newer
	} else {
		t.oldest = pr.newer
	}
	if pr.newer != nil {
		pr.newer.older = pr.older
	} else {
		t.newest = pr.older
	}
	pr.older, pr.newer = nil, nil
	t.n.Add(-1)
}

// victim returns the pending responder that must be evicted to admit a new responder for peerKey at now, whether
// the per-peer cap (true) or global cap (false) triggered it, or nil when there is room without eviction. If a cap
// is reached and the oldest eligible responder is still within kemResponderGrace, it returns errPeerRespondersFull
// or errRespondersFull.
func (t *kemResponderTable) victim(peerKey kemPeerKey, now time.Time) (*kemResponder, bool, error) {
	if t.perPeer[peerKey] >= t.maxPerPeer {
		for pr := t.oldest; pr != nil; pr = pr.newer {
			if pr.peerKey != peerKey {
				continue
			}
			if now.Sub(pr.created) < kemResponderGrace {
				return nil, true, errPeerRespondersFull
			}
			return pr, true, nil
		}
		return nil, true, errPeerRespondersFull
	}
	if int(t.n.Load()) >= t.maxPending {
		oldest := t.oldest
		if oldest == nil || now.Sub(oldest.created) < kemResponderGrace {
			return nil, false, errRespondersFull
		}
		return oldest, false, nil
	}
	return nil, false, nil
}

// unlockedRemove takes a pending responder out of the table and frees its index. Callers hold mu.
func (m *kemHandshakeManager) unlockedRemove(pr *kemResponder) {
	if !pr.state.CompareAndSwap(kemResponderPending, kemResponderGone) {
		return
	}
	m.responders.remove(pr)
	m.hm.pendingIndexes.CompareAndDelete(pr.localIndex, pr)
}

// removeResponder takes a pending responder out of the table.
func (m *kemHandshakeManager) removeResponder(pr *kemResponder) {
	m.mu.Lock()
	m.unlockedRemove(pr)
	m.mu.Unlock()
}

// discard ends a responder that never made it into the table.
func (m *kemHandshakeManager) discard(pr *kemResponder) {
	pr.state.Store(kemResponderGone)
	if pr.localIndex != 0 {
		m.hm.pendingIndexes.CompareAndDelete(pr.localIndex, pr)
	}
}

// expireResponders drops the pending responders whose msg3 never came. The initiator has given up by then: it tries
// msg3 for as long as a responder waits for it. Each retry on the initiator's timer wheel waits up to one extra tick
// (tryInterval), so add that slack to avoid expiring before the initiator's final retry arrives.
func (m *kemHandshakeManager) expireResponders(now time.Time) {
	if m.responders.n.Load() == 0 {
		return
	}
	wheelSlack := time.Duration(m.hm.config.retries) * m.hm.config.tryInterval
	timeout := hsTimeout(m.hm.config.retries, m.hm.config.tryInterval) + wheelSlack
	m.mu.Lock()
	defer m.mu.Unlock()
	for pr := m.responders.oldest; pr != nil && now.Sub(pr.created) > timeout; pr = m.responders.oldest {
		m.unlockedRemove(pr)
		m.hm.metricRespondersExpired.Inc(1)
	}
}

// answered returns the pending responder that answered the msg1 a fragment is a copy of, or nil.
func (m *kemHandshakeManager) answered(fh fragment.Header, sym []byte) *kemResponder {
	m.mu.RLock()
	defer m.mu.RUnlock()
	for _, pr := range m.responders.byInitiator[fh.FragID] {
		if fragment.Matches(pr.msg1, fh, sym) {
			return pr
		}
	}
	return nil
}

// answeredWhole returns the pending responder that answered msg1, a whole message from the initiator with index, or
// nil.
func (m *kemHandshakeManager) answeredWhole(index uint32, msg1 []byte) *kemResponder {
	m.mu.RLock()
	defer m.mu.RUnlock()
	for _, pr := range m.responders.byInitiator[index] {
		if bytes.Equal(pr.msg1, msg1) {
			return pr
		}
	}
	return nil
}

// tunnelAnswered reports whether a tunnel is up with the initiator of this index, made by an ix1_mlkem handshake we
// answered: what still arrives of its msg1 is late.
func (m *kemHandshakeManager) tunnelAnswered(index uint32) bool {
	hi := m.hm.mainHostMap.QueryReverseIndex(index)
	return hi != nil && hi.handshakeExchange.Load().subtype() == header.HandshakeIX1MLKEM
}

// respondersFull reports whether the global pending-responder table is at cap and every entry is still within
// kemResponderGrace, so a new msg1 cannot be admitted yet. Used as a pre-check in handleMsg1 before running
// handshake crypto; admit re-checks authoritatively under mu.Lock.
func (m *kemHandshakeManager) respondersFull(now time.Time) bool {
	if int(m.responders.n.Load()) < m.responders.maxPending {
		return false
	}
	m.mu.RLock()
	full := int(m.responders.n.Load()) >= m.responders.maxPending &&
		m.responders.oldest != nil &&
		now.Sub(m.responders.oldest.created) < kemResponderGrace
	m.mu.RUnlock()
	return full
}

// handleMsg1Fragment reads one fragment of a msg1. A copy of a msg1 already answered is counted, a whole copy's
// worth draws msg2 again, and nothing is reassembled or computed for it. Anything else is reassembled, if its sender
// may keep state here, and answered once whole.
func (m *kemHandshakeManager) handleMsg1Fragment(via ViaSender, packet []byte, h *header.H, fh fragment.Header, sym []byte) {
	now := time.Now()
	key, src := fragKeyFor(via, fh.FragID)

	if pr := m.answered(fh, sym); pr != nil {
		l, err := fh.Layout()
		if err != nil {
			return
		}
		received, whole := m.fragTable.Repeat(key, now, len(packet), l.K)
		if !whole || !m.hm.allowRemote(via, pr.vpnAddrs) {
			return
		}
		validated := via.IsRelayed || (fh.HasCookie() && m.cookies.valid(key, fh.Cookie, now))
		m.sendMsg2(via, pr, true, inboundInfo{validated: validated, received: received, fragID: fh.FragID})
		return
	}
	if m.tunnelAnswered(fh.FragID) {
		return
	}

	validated := via.IsRelayed || (fh.HasCookie() && m.cookies.valid(key, fh.Cookie, now))
	if validated && !via.IsRelayed {
		// An address that showed a cookie counts against a quota of its own, out of reach of whoever shares its
		// prefix.
		src = fragSource{addr: via.UdpAddr}
	}
	if !validated && m.underLoad() {
		m.sendCookie(via, fh.FragID, key, len(packet), now)
		return
	}
	res, err := m.fragTable.Add(key, src, now, fh, sym)
	if errors.Is(err, fragment.ErrSourceQuota) && !validated {
		m.sendCookie(via, fh.FragID, key, len(packet), now)
		return
	}
	if err != nil {
		m.hm.l.Debug("dropping handshake fragment", "from", via, "error", err)
		return
	}
	if res == nil {
		return
	}
	m.handleMsg1(via, reassembled(h, res.Packet), inboundInfo{validated: validated, received: res.Received, fragID: fh.FragID})
}

// handleMsg1 answers a reassembled msg1 with msg2 and waits for msg3 as a pending responder. packet is freshly
// decoded and ours to keep.
func (m *kemHandshakeManager) handleMsg1(via ViaSender, packet []byte, in inboundInfo) {
	hm := m.hm

	// A copy by another path of a msg1 that was reassembled and answered meanwhile is known by its sender's index.
	if pr := m.answeredWhole(in.fragID, packet[header.Len:]); pr != nil {
		m.resendMsg2(via, pr, in)
		return
	}

	if m.respondersFull(time.Now()) {
		hm.metricRejectedRespondersFull.Inc(1)
		hm.l.Debug("Dropping handshake msg1, too many responders are waiting for msg3", "from", via)
		return
	}

	cs := hm.f.pki.getCertState()
	v := cs.DefaultVersion()
	if cs.GetCredential(v) == nil {
		hm.l.Error("Unable to handshake with host because no certificate is available", "from", via, "certVersion", v)
		return
	}

	pr := &kemResponder{}
	pr.Lock()
	defer pr.Unlock()

	machine, err := handshake.NewMachine(
		v, cs.GetCredential,
		hm.certVerifier(), func() (uint32, error) {
			index, err := m.reserveIndex(pr)
			if err == nil {
				pr.localIndex = index
			}
			return index, err
		},
		false, header.HandshakeIX1MLKEM,
	)
	if err != nil {
		hm.l.Error("Failed to create handshake machine", "from", via, "error", err)
		return
	}

	response, _, err := machine.ProcessPacket(nil, packet)
	if err != nil {
		m.discard(pr)
		level := slog.LevelError
		if errors.Is(err, cert.ErrBlockListed) {
			level = slog.LevelDebug
			hm.metricRejectedBlocklisted.Inc(1)
		}
		hm.l.Log(context.Background(), level, "Failed to process handshake packet", "from", via, "error", err)
		return
	}

	remoteCert := machine.PeerCert()
	if remoteCert == nil {
		m.discard(pr)
		hm.l.Error("Handshake did not produce a peer certificate", "from", via)
		return
	}
	vpnAddrs, inNetworks, ok := hm.validatePeerCert(via, remoteCert)
	if !ok {
		m.discard(pr)
		return
	}

	pr.machine = machine
	pr.remoteIndex = machine.RemoteIndex()
	pr.handshakeTime = machine.HandshakeTime()
	pr.vpnAddrs = vpnAddrs
	pr.peerKey = kemPeerKeyFor(remoteCert)
	pr.from = ViaSender{UdpAddr: via.UdpAddr, IsRelayed: via.IsRelayed}
	pr.msg1 = packet[header.Len:]
	pr.msg2 = response

	first, err := m.admit(pr)
	if err != nil {
		m.discard(pr)
		switch {
		case first != nil:
			// Another copy of this msg1 was answered while this one was read.
			m.resendMsg2(via, first, in)
		case errors.Is(err, ErrAlreadySeen):
			// Its tunnel is up, the initiator has what it needs.
		case errors.Is(err, ErrExistingHostInfo):
			hm.l.Debug("Ignoring stale handshake msg1, existing tunnel is newer or equal",
				"vpnAddrs", vpnAddrs, "from", via, "incomingTime", pr.handshakeTime)
		case errors.Is(err, errPeerRespondersFull):
			hm.metricRejectedPeerRespondersFull.Inc(1)
			hm.l.Debug("Dropping handshake msg1, peer has too many responders waiting for msg3",
				"vpnAddrs", vpnAddrs, "from", via)
		case errors.Is(err, errRespondersFull):
			hm.metricRejectedRespondersFull.Inc(1)
			hm.l.Debug("Dropping handshake msg1, too many responders are waiting for msg3",
				"vpnAddrs", vpnAddrs, "from", via)
		default:
			hm.l.Debug("Dropping handshake msg1", "vpnAddrs", vpnAddrs, "from", via, "error", err)
		}
		return
	}

	msg := "Handshake message received"
	if !inNetworks {
		msg = "Handshake message received, but no vpnNetworks in common."
	}
	hm.l.Info(msg,
		"vpnAddrs", vpnAddrs,
		"from", via,
		"certName", remoteCert.Certificate.Name(),
		"certVersion", remoteCert.Certificate.Version(),
		"fingerprint", remoteCert.Fingerprint,
		"issuer", remoteCert.Certificate.Issuer(),
		"initiatorIndex", pr.remoteIndex,
		"responderIndex", pr.localIndex,
		"handshake", mLogFields(uint64(machine.MessageIndex()), machine.Subtype()),
	)

	m.sendMsg2(via, pr, false, in)
}

var (
	// errRespondersFull is a msg1 turned away because every pending responder is too young to make room for it.
	errRespondersFull = errors.New("too many pending responders")
	// errPeerRespondersFull is a msg1 turned away because the peer's own pending responders are at cap and too young.
	errPeerRespondersFull = errors.New("too many pending responders for peer")
)

// admit puts pr in the table, unless its msg1 needs no new answer. It returns the responder that already answered
// the same msg1 with ErrAlreadySeen, ErrAlreadySeen alone when the tunnel that msg1 asked for is up,
// ErrExistingHostInfo when a tunnel with the peer is newer than the msg1, and errPeerRespondersFull or
// errRespondersFull when there is no room. All of it is checked again, against what is true then, when msg3
// completes the handshake.
func (m *kemHandshakeManager) admit(pr *kemResponder) (*kemResponder, error) {
	hm := m.hm
	hm.mainHostMap.RLock()
	defer hm.mainHostMap.RUnlock()
	m.mu.Lock()
	defer m.mu.Unlock()

	if primary := hm.mainHostMap.Hosts[pr.vpnAddrs[0]]; primary != nil {
		for _, hi := range hm.mainHostMap.unlockedGetHostList(pr.vpnAddrs[0]) {
			if hi.remoteIndexId == pr.remoteIndex && hi.handshakeExchange.Load().subtype() == header.HandshakeIX1MLKEM {
				return nil, ErrAlreadySeen
			}
		}
		if primary.lastHandshakeTime >= pr.handshakeTime && !primary.ConnectionState.initiator {
			return nil, ErrExistingHostInfo
		}
	}

	for _, first := range m.responders.byInitiator[pr.remoteIndex] {
		if bytes.Equal(first.msg1, pr.msg1) {
			return first, ErrAlreadySeen
		}
	}

	// Stamped under the lock, so the list is in the order of the stamps.
	pr.created = time.Now()
	evict, peerCap, err := m.responders.victim(pr.peerKey, pr.created)
	if err != nil {
		return nil, err
	}
	if evict != nil {
		m.unlockedRemove(evict)
		if peerCap {
			hm.metricRespondersPeerEvicted.Inc(1)
		} else {
			hm.metricRespondersEvicted.Inc(1)
		}
	}

	pr.state.Store(kemResponderPending)
	m.responders.add(pr)
	return nil, nil
}

// sendMsg2 sends a pending responder's msg2 back the way a msg1, or a copy of one, came. To an address that has not
// shown it receives there, the fragments are held to the amplification budget, and a msg2 too big for it waits for
// the initiator to come back with a cookie.
func (m *kemHandshakeManager) sendMsg2(via ViaSender, pr *kemResponder, cached bool, in inboundInfo) {
	hm := m.hm
	logFields := []any{
		"vpnAddrs", pr.vpnAddrs,
		"handshake", mLogFields(2, header.HandshakeIX1MLKEM),
		"cached", cached,
		"initiatorIndex", pr.remoteIndex,
		"responderIndex", pr.localIndex,
	}

	send, err := m.sendTo(via)
	if err != nil {
		hm.l.Error("Failed to send handshake message", append(logFields, "error", err)...)
		return
	}
	if via.IsRelayed {
		logFields = append(logFields, "relay", via.relayHI.vpnAddrs[0])
		via.relayHI.relayState.UpdateRelayForByIdxState(via.relay.LocalIndex, Established)
	} else {
		logFields = append(logFields, "from", via)
	}

	now, later, err := fragmentResponse(pr.msg2, pr.localIndex, &pr.nextSymbol, in.budget())
	if errors.Is(err, errOverBudget) {
		key, _ := fragKeyFor(via, pr.remoteIndex)
		m.sendCookie(via, pr.remoteIndex, key, in.received, time.Now())
		hm.l.Debug("Handshake response exceeds the amplification budget, asking the initiator to show its address", logFields...)
		return
	}
	if err != nil {
		hm.l.Error("Failed to send handshake message", append(logFields, "error", err)...)
		return
	}

	if err := m.transmit(now, later, send, pr); err != nil {
		hm.l.Error("Failed to send handshake message", append(logFields, "error", err)...)
		return
	}
	hm.l.Info("Handshake message sent", logFields...)
}

// resendMsg2 answers a whole copy of a msg1 a pending responder already answered. It moves nothing: the tunnel's
// remote is where msg3 comes from.
func (m *kemHandshakeManager) resendMsg2(via ViaSender, pr *kemResponder, in inboundInfo) {
	if !m.hm.allowRemote(via, pr.vpnAddrs) {
		return
	}
	m.sendMsg2(via, pr, true, in)
}

// handleMsg3Fragment collects a fragment of msg3 and reads the message once it is whole. Only the initiator a
// responder answered sends it one, so there is one slot.
func (m *kemHandshakeManager) handleMsg3Fragment(via ViaSender, pr *kemResponder, h *header.H, fh fragment.Header, sym []byte) {
	pr.Lock()
	defer pr.Unlock()
	if pr.state.Load() != kemResponderPending || fh.FragID != pr.remoteIndex || !m.hm.allowRemote(via, pr.vpnAddrs) {
		return
	}
	a := pr.msg3.assembly(fh)
	if a == nil {
		return
	}
	if ready, err := a.Add(fh, sym); err != nil || !ready {
		return
	}
	pr.msg3 = fragSlot{}
	if msg, ok := m.decodeFragments(via, h, a); ok {
		m.readMsg3(via, pr, msg)
	}
}

// readMsg3 reads the initiator's reassembled msg3, which proves it holds the key of the certificate msg1 showed, puts
// the tunnel in the main hostmap and confirms it with msg4. packet is freshly decoded and ours to keep.
func (m *kemHandshakeManager) readMsg3(via ViaSender, pr *kemResponder, packet []byte) {
	hm := m.hm
	f := hm.f
	if pr.state.Load() != kemResponderPending || !hm.allowRemote(via, pr.vpnAddrs) {
		return
	}

	machine := pr.machine
	response, result, err := machine.ProcessPacket(nil, packet)
	if err != nil {
		if !machine.Failed() {
			hm.l.Debug("Failed to process handshake packet", "vpnAddrs", pr.vpnAddrs, "from", via, "error", err)
			return
		}
		hm.l.Warn("Failed to process handshake packet, abandoning", "vpnAddrs", pr.vpnAddrs, "from", via, "error", err)
		m.removeResponder(pr)
		return
	}
	if result == nil {
		hm.l.Error("Handshake msg3 did not complete the handshake", "vpnAddrs", pr.vpnAddrs, "from", via)
		m.removeResponder(pr)
		return
	}

	connState, err := newConnectionStateFromResult(result)
	if err != nil {
		hm.l.Error("Discarding handshake with an invalid message index", "error", err, "vpnAddrs", pr.vpnAddrs)
		m.removeResponder(pr)
		return
	}

	hostinfo := &HostInfo{
		ConnectionState:   connState,
		localIndexId:      result.LocalIndex,
		remoteIndexId:     result.RemoteIndex,
		vpnAddrs:          pr.vpnAddrs,
		lastHandshakeTime: result.HandshakeTime,
		remotes:           hm.lightHouse.QueryCache(pr.vpnAddrs),
		relayState: RelayState{
			relays:         nil,
			relayForByAddr: map[netip.Addr]*Relay{},
			relayForByIdx:  map[uint32]*Relay{},
		},
	}
	hostinfo.buildNetworks(f.myVpnNetworksTable, result.RemoteCert.Certificate)

	// The tunnel keeps msg3 and msg4, so a copy of msg3, sent because msg4 was lost, gets msg4 again from the
	// moment the tunnel is in the hostmap.
	hostinfo.setHandshakeExchange(packet[header.Len:], response)

	// msg2 reached the initiator by this path, and its msg3 came back by it.
	if !via.IsRelayed {
		addr := via.UdpAddr
		hostinfo.remote.Store(&addr)
	} else {
		hostinfo.relayState.InsertRelayTo(via.relayHI.vpnAddrs[0])
	}

	existing, err := m.completeResponder(pr, hostinfo)
	if errors.Is(err, errResponderGone) {
		hm.l.Debug("Dropping handshake msg3, its responder was given up while it was read", "vpnAddrs", pr.vpnAddrs, "from", via)
		return
	}
	if err != nil {
		hm.logCheckAndCompleteError(err, existing, hostinfo, via, header.HandshakeIX1MLKEM, result.MessageIndex)
		return
	}
	pr.machine = nil

	// The initiator is who its certificate says, so now its address is worth knowing.
	if !via.IsRelayed {
		hostinfo.remotes.LearnRemote(hostinfo.vpnAddrs[0], via.UdpAddr)
	}
	hostinfo.remotes.RefreshFromHandshake(hostinfo.vpnAddrs)
	// Don't wait for UpdateWorker
	if f.lightHouse.IsAnyLighthouseAddr(hostinfo.vpnAddrs) {
		f.lightHouse.TriggerUpdate()
	}

	remoteCert := result.RemoteCert
	hm.l.Info("Handshake completed",
		"vpnAddrs", hostinfo.vpnAddrs,
		"from", via,
		"certName", remoteCert.Certificate.Name(),
		"certVersion", remoteCert.Certificate.Version(),
		"fingerprint", remoteCert.Fingerprint,
		"issuer", remoteCert.Certificate.Issuer(),
		"initiatorIndex", result.RemoteIndex,
		"responderIndex", result.LocalIndex,
		"handshake", mLogFields(uint64(machine.MessageIndex()), machine.Subtype()),
		"durationNs", time.Since(pr.created).Nanoseconds(),
	)

	m.sendMsg4(via, response, hostinfo, false)
}

// completeResponder moves a pending responder's tunnel into the main hostmap and the responder out of the table, in
// one step under both locks. The responder leaves the table whether or not the hostmap takes its tunnel.
func (m *kemHandshakeManager) completeResponder(pr *kemResponder, hostinfo *HostInfo) (*HostInfo, error) {
	hm := m.hm
	hm.mainHostMap.Lock()
	defer hm.mainHostMap.Unlock()
	m.mu.Lock()
	defer m.mu.Unlock()

	// It may have expired or made room while msg3 was read, and its index may be someone else's by now.
	if pr.state.Load() != kemResponderPending {
		return nil, errResponderGone
	}
	existing, err := hm.unlockedCheckAndComplete(hostinfo, hm.f, pr)
	// The index is in the main hostmap, if the tunnel was taken, before it leaves pendingIndexes.
	m.unlockedRemove(pr)
	return existing, err
}

// sendMsg4 sends the confirmation, always as one packet: it is a header and an authentication tag.
func (m *kemHandshakeManager) sendMsg4(via ViaSender, msg []byte, hostinfo *HostInfo, cached bool) {
	hm := m.hm
	peerCert := hostinfo.ConnectionState.peerCert
	logFields := []any{
		"vpnAddrs", hostinfo.vpnAddrs,
		"handshake", mLogFields(4, header.HandshakeIX1MLKEM),
		"cached", cached,
		"initiatorIndex", hostinfo.remoteIndexId,
		"responderIndex", hostinfo.localIndexId,
		"certName", peerCert.Certificate.Name(),
		"certVersion", peerCert.Certificate.Version(),
		"fingerprint", peerCert.Fingerprint,
		"issuer", peerCert.Certificate.Issuer(),
	}

	send, err := m.sendTo(via)
	if err != nil {
		hm.l.Error("Failed to send handshake message", append(logFields, "error", err)...)
		return
	}
	if via.IsRelayed {
		logFields = append(logFields, "relay", via.relayHI.vpnAddrs[0])
		hostinfo.relayState.InsertRelayTo(via.relayHI.vpnAddrs[0])
		via.relayHI.relayState.UpdateRelayForByIdxState(via.relay.LocalIndex, Established)
	} else {
		logFields = append(logFields, "from", via)
	}

	hm.messageMetrics.Tx(header.Handshake, header.HandshakeIX1MLKEM, 1)
	if err := send(msg); err != nil {
		hm.l.Error("Failed to send handshake message", append(logFields, "error", err)...)
		return
	}
	hm.l.Info("Handshake message sent", logFields...)
}

// lateMsg3 returns the tunnel a msg3 sent to index completed, with the msg3 and msg4 it keeps, if the initiator may
// still be waiting for msg4: nothing has arrived over the tunnel yet.
func (m *kemHandshakeManager) lateMsg3(index uint32) (*HostInfo, *handshakeExchange) {
	hostinfo := m.hm.mainHostMap.QueryIndex(index)
	if hostinfo == nil {
		return nil, nil
	}
	ex := hostinfo.handshakeExchange.Load()
	if ex.subtype() != header.HandshakeIX1MLKEM || hostinfo.ConnectionState.heardFromPeer(4) {
		return nil, nil
	}
	return hostinfo, ex
}

// answerLateMsg3Fragment counts a fragment of a copy of the msg3 that completed a tunnel, and sends msg4 again for
// every whole copy's worth on a path, as for a msg1.
func (m *kemHandshakeManager) answerLateMsg3Fragment(via ViaSender, h *header.H, fh fragment.Header, sym []byte, received int) {
	hostinfo, ex := m.lateMsg3(h.RemoteIndex)
	if hostinfo == nil || hostinfo.remoteIndexId != fh.FragID || !fragment.Matches(ex.req, fh, sym) {
		return
	}
	l, err := fh.Layout()
	if err != nil {
		return
	}
	key, _ := fragKeyFor(via, fh.FragID)
	key.stage = 3
	if _, whole := m.fragTable.Repeat(key, time.Now(), received, l.K); !whole || !m.hm.allowRemote(via, hostinfo.vpnAddrs) {
		return
	}
	m.sendMsg4(via, ex.resp, hostinfo, true)
}
