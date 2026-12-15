package nebula

import (
	"bytes"
	"context"
	"errors"
	"log/slog"
	"net/netip"
	"slices"
	"sync"
	"time"

	"github.com/slackhq/nebula/cert"
	"github.com/slackhq/nebula/handshake"
	"github.com/slackhq/nebula/header"
)

// handshakePhase tracks where a pending KEM handshake is in its lifecycle.
type handshakePhase uint8

const (
	// phaseInit is an initiator that has not built its first message yet.
	phaseInit handshakePhase = iota
	// phaseBroadcasting is an initiator retrying msg1 across all known remotes and relays.
	phaseBroadcasting
	// phaseAwaitingPeer is an initiator retrying a later message on a bound return path.
	phaseAwaitingPeer
	// phaseConfirming is an initiator whose tunnel is up, resending its final message
	// and TestRequest until the peer is heard on the tunnel.
	phaseConfirming
	// phaseResponderWaiting is a responder waiting for the initiator's next message (e.g., msg3).
	phaseResponderWaiting
)

// kemHandshake is a pending hybrid KEM handshake (initiator or responder).
type kemHandshake struct {
	HandshakeHostInfo

	attempt  uint64           // Monotonic outbound attempt ID; 0 for responders
	outbound *outboundMessage // Last message an initiator built, resent on each retry

	fragPeerState
}

// phase derives the handshake's current lifecycle phase from its underlying fields
// so there is a single source of truth that cannot drift out of sync.
func (hh *kemHandshake) phase() handshakePhase {
	switch {
	case hh.machine != nil && !hh.machine.Initiator():
		return phaseResponderWaiting
	case hh.machine != nil && hh.machine.NeedsConfirmation():
		return phaseConfirming
	case hh.outbound == nil:
		return phaseInit
	case hh.outbound.sendOnReturnPath == nil:
		return phaseBroadcasting
	default:
		return phaseAwaitingPeer
	}
}

// kemHandshakeManager handles hybrid post-quantum KEM handshakes
// (HandshakeIX1MLKEM / HandshakeIX1MLKEMFragmented).
type kemHandshakeManager struct {
	hm *HandshakeManager

	// Mutex for interacting with vpnIps and indexes.
	// Lock order: hh.Lock -> mainHostMap -> kem.Lock -> lightHouse -> RemoteList.
	sync.RWMutex
	vpnIps  map[netip.Addr]*kemHandshake
	indexes map[uint32]*kemHandshake
	// attempts numbers the outbound handshake attempts, see outboundRetry.
	attempts uint64

	OutboundHandshakeTimer *LockingTimerWheel[outboundRetry]

	fragTransport
}

func newKEMHandshakeManager(hm *HandshakeManager) *kemHandshakeManager {
	m := &kemHandshakeManager{
		hm:                     hm,
		vpnIps:                 map[netip.Addr]*kemHandshake{},
		indexes:                map[uint32]*kemHandshake{},
		OutboundHandshakeTimer: NewLockingTimerWheel[outboundRetry](hm.config.tryInterval, hsTimeout(hm.config.retries, hm.config.tryInterval)),
	}
	m.initFragmentTransport(hm.config.fragment)
	return m
}

func (m *kemHandshakeManager) tick(now time.Time) {
	m.nextOutboundTimerTick(now)
	m.tickFragmentTransport(now)
	m.expirePendingResponders(now)
}

// handleMessage takes a whole handshake message, as it arrived or reassembled from fragments.
func (m *kemHandshakeManager) handleMessage(via ViaSender, packet []byte, h *header.H, in inboundInfo) {
	// First message of a new handshake.
	if h.MessageCounter == 1 {
		m.beginHandshake(via, packet, h, in)
		return
	}

	// Continuation messages must match a pending handshake by index.
	// Anything else is an orphaned packet (e.g., late retransmit after timeout) and is dropped.
	if hh := m.queryIndex(h.RemoteIndex); hh != nil {
		m.continueHandshake(via, hh, packet, in.fragmented)
	}
}

// outboundRetry is an entry in OutboundHandshakeTimer. Entries stay in the wheel after their attempt ends, so each
// carries its attempt number and handleOutbound skips entries for an attempt that is no longer current. A number
// rather than a pointer keeps ended attempts collectable.
type outboundRetry struct {
	vpnAddr netip.Addr
	attempt uint64
	// confirmingIndex is the local index of a handshake that is confirming, and zero otherwise. A confirming
	// handshake is no longer in the map by peer address, where a newer handshake with the same peer may be.
	confirmingIndex uint32
}

// handshakeForRetry returns the handshake that retryAttempt was scheduled for, or nil if that handshake has ended. A
// lighthouse trigger has no attempt number, and gets the handshake currently pending for the address.
func (m *kemHandshakeManager) handshakeForRetry(retryAttempt outboundRetry, lighthouseTriggered bool) *kemHandshake {
	m.RLock()
	defer m.RUnlock()
	hh := m.vpnIps[retryAttempt.vpnAddr]
	if retryAttempt.confirmingIndex != 0 {
		hh = m.indexes[retryAttempt.confirmingIndex]
	}
	if hh == nil || (!lighthouseTriggered && hh.attempt != retryAttempt.attempt) {
		return nil
	}
	return hh
}

func (m *kemHandshakeManager) nextOutboundTimerTick(now time.Time) {
	m.OutboundHandshakeTimer.Advance(now)
	for {
		r, has := m.OutboundHandshakeTimer.Purge()
		if !has {
			break
		}
		m.handleOutbound(r, false)
	}
}

// handleOutbound retries the initiator's current outbound message, or times out
// the handshake when retries are exhausted.
func (m *kemHandshakeManager) handleOutbound(retryAttempt outboundRetry, lighthouseTriggered bool) {
	hh := m.handshakeForRetry(retryAttempt, lighthouseTriggered)
	if hh == nil {
		return
	}
	hh.Lock()
	defer hh.Unlock()

	if hh.phase() == phaseConfirming && m.endIfConfirmed(hh) {
		return
	}
	if lighthouseTriggered && (hh.phase() == phaseAwaitingPeer || hh.phase() == phaseConfirming) {
		// Lighthouse triggers carry new addresses for the peer, which aren't used once bound to a return path.
		return
	}

	if hh.counter >= m.hm.config.retries {
		m.timeoutHandshake(hh, retryAttempt.vpnAddr)
		return
	}

	hh.counter++

	if hh.phase() == phaseInit {
		if !m.buildInitialPacket(hh) {
			if hh.machine != nil {
				// Failed after attaching the Machine (which cannot be replaced);
				// abandon immediately rather than spinning empty retries until timeout.
				m.deleteHostInfo(hh.hostinfo)
				return
			}
			m.OutboundHandshakeTimer.Add(retryAttempt, m.hm.config.tryInterval*time.Duration(hh.counter))
			return
		}
	}

	switch hh.phase() {
	case phaseBroadcasting:
		m.retryBroadcast(hh, retryAttempt, lighthouseTriggered)
	case phaseAwaitingPeer, phaseConfirming:
		m.retryReturnPath(hh, retryAttempt)
	}
}

func (m *kemHandshakeManager) timeoutHandshake(hh *kemHandshake, vpnIp netip.Addr) {
	hm := m.hm
	fields := []any{
		"udpAddrs", hh.hostinfo.GetRemotes().CopyAddrs(hm.mainHostMap.GetPreferredRanges()),
		"initiatorIndex", hh.hostinfo.localIndexId,
		"durationNs", time.Since(hh.startTime).Nanoseconds(),
	}
	if hh.machine != nil {
		fields = append(fields, "handshake", mLogFields(uint64(hh.machine.MessageIndex()), hh.machine.Subtype()))
	}
	if hh.phase() == phaseConfirming {
		hh.hostinfo.logger(hm.l).Info("Handshake timed out, the peer never confirmed it; closing tunnel", fields...)
		hm.f.closeTunnel(hh.hostinfo)
	} else {
		hh.hostinfo.logger(hm.l).Info("Handshake timed out", fields...)
	}
	hm.metricTimedOut.Inc(1)
	m.deleteHostInfo(hh.hostinfo)
	hm.maybeMarkECMPDown(vpnIp)
}

// retryReturnPath resends a non-initial message over the path the peer answered on.
func (m *kemHandshakeManager) retryReturnPath(hh *kemHandshake, retryAttempt outboundRetry) {
	hm := m.hm
	if hm.l.Enabled(context.Background(), slog.LevelDebug) {
		hh.hostinfo.logger(hm.l).Debug("Resending handshake message, not answered yet",
			"attempts", hh.counter,
			"handshake", mLogFields(uint64(hh.machine.MessageIndex()), hh.machine.Subtype()),
		)
	}
	m.sendOutbound(hh)
	if hh.phase() == phaseConfirming {
		// If the peer already brought its tunnel up and only its first packet was lost,
		// a TestRequest prompts a TestReply.
		m.sendTest(hh.hostinfo, header.TestRequest)
	}
	m.OutboundHandshakeTimer.Add(retryAttempt, hm.config.tryInterval*time.Duration(hh.counter))
}

// retryBroadcast sends msg1 to every known remote address and relay for the peer.
func (m *kemHandshakeManager) retryBroadcast(hh *kemHandshake, retryAttempt outboundRetry, lighthouseTriggered bool) {
	hm := m.hm
	vpnIp := retryAttempt.vpnAddr
	hostinfo := hh.hostinfo

	hm.refreshRemotes(hostinfo, vpnIp)
	remotes := hostinfo.GetRemotes().CopyAddrs(hm.mainHostMap.GetPreferredRanges())
	remotesHaveChanged := !slices.Equal(remotes, hh.lastRemotes)

	// We only care about a lighthouse trigger if we have new remotes to send to.
	if lighthouseTriggered && !remotesHaveChanged {
		return
	}

	hsFields := mLogFields(uint64(hh.machine.MessageIndex()), hh.outbound.wireSubtype(hh.machine.Subtype()))

	hh.lastRemotes = remotes

	// Re-query the lighthouse once at attempt 5 if we only know <= 1 remote,
	// in case our initial query raced with the peer registering.
	if len(remotes) <= 1 && hh.counter == 5 {
		hm.lightHouse.QueryServer(vpnIp)
	}

	var sentTo []netip.AddrPort
	if err := m.sendOutboundBroadcast(hh, vpnIp, func(addr netip.AddrPort, err error) {
		if err != nil {
			level := slog.LevelDebug
			if remotesHaveChanged {
				level = slog.LevelError
			}
			hostinfo.logger(hm.l).Log(context.Background(), level, "Failed to send handshake message",
				"udpAddr", addr,
				"initiatorIndex", hostinfo.localIndexId,
				"handshake", hsFields,
				"error", err,
			)
		} else {
			sentTo = append(sentTo, addr)
		}
	}); err != nil {
		hostinfo.logger(hm.l).Error("Failed to fragment handshake", "error", err)
		m.OutboundHandshakeTimer.Add(retryAttempt, hm.config.tryInterval*time.Duration(hh.counter))
		return
	}

	if remotesHaveChanged {
		hostinfo.logger(hm.l).Info("Handshake message sent",
			"udpAddrs", sentTo,
			"initiatorIndex", hostinfo.localIndexId,
			"handshake", hsFields,
		)
	} else if hm.l.Enabled(context.Background(), slog.LevelDebug) {
		hostinfo.logger(hm.l).Debug("Handshake message sent",
			"udpAddrs", sentTo,
			"initiatorIndex", hostinfo.localIndexId,
			"handshake", hsFields,
		)
	}

	// A lighthouse trigger doesn't remove the existing timer entry, so don't double-add.
	if !lighthouseTriggered {
		m.OutboundHandshakeTimer.Add(retryAttempt, hm.config.tryInterval*time.Duration(hh.counter))
	}
}

// setOutbound replaces hh's outbound message with msg, which was written in answer to a message received by via.
// answeringFragments is true if that received message arrived as fragments.
// If msg can not be sent at all, an error is returned and the outbound message is left unchanged.
func (m *kemHandshakeManager) setOutbound(hh *kemHandshake, msg []byte, via ViaSender, answeringFragments bool) error {
	send, err := m.sendTo(via)
	if err != nil {
		return err
	}
	outbound, err := m.newOutbound(msg, hh.hostinfo.localIndexId, send, answeringFragments)
	if err != nil {
		return err
	}
	if hh.outbound != nil {
		hh.outbound.replaced.Store(true)
	}
	hh.outbound = outbound
	// The previous message was answered, so the retry count and the wait between retries start over.
	hh.counter = 1
	return nil
}

// sendOutbound sends hh's outbound message on its return path. It sends nothing if there is no outbound message or
// it has no return path: a first message is sent to every known address by handleOutbound.
// Errors are only logged, since the message is sent again on the next retry.
func (m *kemHandshakeManager) sendOutbound(hh *kemHandshake) {
	if hh.outbound == nil || hh.outbound.sendOnReturnPath == nil {
		return
	}
	// When confirming, send repair fragments immediately alongside data fragments so a lost
	// fragment doesn't delay reassembly behind cached data packets sent right after.
	if err := m.sendOutboundTo(hh, hh.outbound.sendOnReturnPath, hh.phase() == phaseConfirming); err != nil {
		hh.hostinfo.logger(m.hm.l).Debug("Failed to send handshake message", "error", err)
	}
}

// endIfConfirmed deletes hh if it is confirming and either a packet from the peer
// has decrypted on its tunnel or the tunnel was already closed.
func (m *kemHandshakeManager) endIfConfirmed(hh *kemHandshake) bool {
	if hh.phase() != phaseConfirming {
		return false
	}
	hostinfo := hh.hostinfo
	switch {
	case m.hm.mainHostMap.QueryIndex(hostinfo.localIndexId) != hostinfo:
		// Closed already.
	case hostinfo.ConnectionState.heardFromPeer(uint64(hh.machine.MessageIndex())):
	default:
		return false
	}
	m.deleteHostInfo(hostinfo)
	return true
}

// testReplyReceived ends the handshake that is confirming on hostinfo's tunnel, if there is one, rather than leave
// that to its next retry. A responder sends a TestReply when it completes a handshake whose last message was the
// initiator's.
func (m *kemHandshakeManager) testReplyReceived(hostinfo *HostInfo) {
	hh := m.queryIndex(hostinfo.localIndexId)
	if hh == nil || hh.hostinfo != hostinfo {
		return
	}
	hh.Lock()
	defer hh.Unlock()
	m.endIfConfirmed(hh)
}

// sendTest sends an empty test packet over a tunnel that a handshake just brought up. A responder sends a TestReply
// when it completes a handshake whose last message was the initiator's, which confirms that message arrived. A
// confirming initiator sends a TestRequest with each retry, so that a responder which already has the tunnel sends
// another TestReply.
func (m *kemHandshakeManager) sendTest(hostinfo *HostInfo, st header.MessageSubType) {
	cs := hostinfo.ConnectionState
	if cs == nil {
		// No tunnel, so no keys to send with.
		return
	}
	// The packet is empty, so even relayed it is just two headers and two tags.
	out := make([]byte, 2*(header.Len+cs.eKey.Overhead()))
	m.hm.f.send(header.Test, st, cs, hostinfo, []byte{}, make([]byte, 12, 12), out)
}

func (m *kemHandshakeManager) startHandshake(vpnAddr netip.Addr, cacheCb func(*HandshakeHostInfo)) *HostInfo {
	hm := m.hm
	m.Lock()

	if hh, ok := m.vpnIps[vpnAddr]; ok {
		// We are already trying to handshake with this vpn ip
		if cacheCb != nil {
			cacheCb(&hh.HandshakeHostInfo)
		}
		m.Unlock()
		return hh.hostinfo
	}

	hostinfo := newOutboundHostInfo(vpnAddr, hm.lightHouse.QueryCache([]netip.Addr{vpnAddr}))

	m.attempts++
	hh := &kemHandshake{
		HandshakeHostInfo: HandshakeHostInfo{
			hostinfo:  hostinfo,
			startTime: time.Now(),
		},
		attempt: m.attempts,
	}
	m.vpnIps[vpnAddr] = hh
	hm.metricInitiated.Inc(1)
	m.OutboundHandshakeTimer.Add(outboundRetry{vpnAddr: vpnAddr, attempt: hh.attempt}, hm.config.tryInterval)

	if cacheCb != nil {
		cacheCb(&hh.HandshakeHostInfo)
	}

	// If this is a static host, we don't need to wait for the HostQueryReply
	// We can trigger the handshake right now
	_, doTrigger := hm.lightHouse.GetStaticHostList()[vpnAddr]
	if !doTrigger {
		// Add any calculated remotes, and trigger early handshake if one found
		doTrigger = hm.lightHouse.addCalculatedRemotes(vpnAddr)
	}

	if doTrigger {
		select {
		case hm.trigger <- vpnAddr:
		default:
		}
	}

	m.Unlock()
	hm.lightHouse.QueryServer(vpnAddr)
	// If this host came from a static_map hostname its addresses may have moved, retries will pick up anything new
	hostinfo.GetRemotes().ResolveHostnames()
	return hostinfo
}

// complete brings up the tunnel of hh, an initiator, and removes hh from the map by peer address, since
// the tunnel now exists. If hh is confirming it stays in the map by index.
func (m *kemHandshakeManager) complete(hh *kemHandshake, f *Interface) {
	hm := m.hm
	hostinfo := hh.hostinfo
	hm.mainHostMap.Lock()
	defer hm.mainHostMap.Unlock()
	m.Lock()
	defer m.Unlock()

	existingRemoteIndex, found := hm.mainHostMap.RemoteIndexes[hostinfo.remoteIndexId]
	if found && existingRemoteIndex != nil {
		hostinfo.logger(hm.l).Info("New host shadows existing host remoteIndex",
			"collision", existingRemoteIndex.vpnAddrs,
		)
	}

	// Remove from the pending hostmap first. A confirming handshake stays in m.indexes
	// until the peer is heard on the tunnel, but leaves m.vpnIps so a new handshake can start.
	if hh.machine != nil && hh.machine.NeedsConfirmation() {
		m.unlockedDeleteVpnAddrs(hostinfo)
	} else {
		m.unlockedDeleteHostInfo(hostinfo)
	}
	hm.mainHostMap.unlockedAddHostInfo(hostinfo, f)
	hm.ecmpGateways.markUp(hostinfo.vpnAddrs...)
}

// allocateIndex generates a unique localIndexId for this HostInfo
// and adds it to the pending index registry.
func (m *kemHandshakeManager) allocateIndex(hh *kemHandshake) (uint32, error) {
	hm := m.hm
	hm.mainHostMap.RLock()
	defer hm.mainHostMap.RUnlock()
	m.Lock()
	defer m.Unlock()

	for range 32 {
		index, err := generateIndex(hm.l)
		if err != nil {
			return 0, err
		}

		if _, inMain := hm.mainHostMap.Indexes[index]; inMain {
			continue
		}
		if _, loaded := hm.pendingIndexes.LoadOrStore(index, hh); loaded {
			continue
		}
		hh.hostinfo.localIndexId = index
		m.indexes[index] = hh
		return index, nil
	}

	return 0, errors.New("failed to generate unique localIndexId")
}

func (m *kemHandshakeManager) deleteHostInfo(hostinfo *HostInfo) {
	m.Lock()
	defer m.Unlock()
	m.unlockedDeleteHostInfo(hostinfo)
}

// unlockedDeleteVpnAddrs removes hostinfo's handshake from the map by peer address.
func (m *kemHandshakeManager) unlockedDeleteVpnAddrs(hostinfo *HostInfo) {
	for _, addr := range hostinfo.vpnAddrs {
		if cur, ok := m.vpnIps[addr]; ok && cur.hostinfo == hostinfo {
			delete(m.vpnIps, addr)
		}
	}

	if len(m.vpnIps) == 0 {
		m.vpnIps = map[netip.Addr]*kemHandshake{}
	}
}

func (m *kemHandshakeManager) unlockedDeleteHostInfo(hostinfo *HostInfo) {
	m.unlockedDeleteVpnAddrs(hostinfo)

	if cur, ok := m.indexes[hostinfo.localIndexId]; ok && cur.hostinfo == hostinfo {
		delete(m.indexes, hostinfo.localIndexId)
		m.hm.pendingIndexes.CompareAndDelete(hostinfo.localIndexId, cur)
	}
	if len(m.indexes) == 0 {
		m.indexes = map[uint32]*kemHandshake{}
	}

	if m.hm.l.Enabled(context.Background(), slog.LevelDebug) {
		m.hm.l.Debug("Pending hostmap hostInfo deleted",
			"hostMap", mLogMap(len(m.vpnIps), hostinfo),
		)
	}
}

func mLogMap(size int, hostinfo *HostInfo) m {
	return m{"mapTotalSize": size, "vpnAddrs": hostinfo.vpnAddrs, "indexNumber": hostinfo.localIndexId, "remoteIndexNumber": hostinfo.remoteIndexId}
}

func (m *kemHandshakeManager) copyPending(vpnAddr netip.Addr) *ControlHostInfo {
	hh := m.queryVpnIp(vpnAddr)
	if hh == nil {
		return nil
	}
	hh.Lock()
	defer hh.Unlock()
	m.RLock()
	defer m.RUnlock()
	ch := copyHostInfo(hh.hostinfo, m.hm.mainHostMap.GetPreferredRanges())
	return &ch
}

func (m *kemHandshakeManager) queryVpnIp(vpnIp netip.Addr) *kemHandshake {
	m.RLock()
	defer m.RUnlock()
	return m.vpnIps[vpnIp]
}

func (m *kemHandshakeManager) queryIndex(index uint32) *kemHandshake {
	m.RLock()
	defer m.RUnlock()
	return m.indexes[index]
}

func (m *kemHandshakeManager) forEachVpnAddr(f controlEach) {
	m.RLock()
	defer m.RUnlock()

	for _, v := range m.vpnIps {
		f(v.hostinfo)
	}
}

func (m *kemHandshakeManager) forEachIndex(f controlEach) {
	m.RLock()
	defer m.RUnlock()

	for _, v := range m.indexes {
		f(v.hostinfo)
	}
}

func (m *kemHandshakeManager) pendingHostsLen() int {
	m.RLock()
	defer m.RUnlock()
	return len(m.vpnIps)
}

func (m *kemHandshakeManager) pendingIndexesLen() int {
	m.RLock()
	defer m.RUnlock()
	return len(m.indexes)
}

// buildInitialPacket creates the initiator's first handshake message.
func (m *kemHandshakeManager) buildInitialPacket(hh *kemHandshake) bool {
	if hh.machine != nil {
		return false
	}

	hm := m.hm
	cs := hm.f.pki.getCertState()
	v := selectInitVersion(cs, hh.initiatingVersionOverride, hh.hostinfo.vpnAddrs)

	cred := cs.GetCredential(v)
	if cred == nil {
		hm.f.l.Error("Unable to handshake with host because no certificate is available",
			"vpnAddrs", hh.hostinfo.vpnAddrs, "certVersion", v)
		return false
	}

	machine, err := handshake.NewMachine(
		v, cs.GetCredential,
		hm.certVerifier(), func() (uint32, error) { return m.allocateIndex(hh) },
		true, header.HandshakeIX1MLKEM,
	)
	if err != nil {
		hm.f.l.Error("Failed to create handshake machine",
			"vpnAddrs", hh.hostinfo.vpnAddrs, "error", err)
		return false
	}

	// Initiate allocates the index, which puts hh in m.indexes, so the Machine is attached first.
	hh.machine = machine
	msg, err := machine.Initiate(nil)
	if err != nil {
		hm.f.l.Error("Failed to initiate handshake",
			"vpnAddrs", hh.hostinfo.vpnAddrs, "error", err)
		return false
	}

	outbound, err := m.newOutbound(msg, hh.hostinfo.localIndexId, nil, false)
	if err != nil {
		hm.f.l.Error("Failed to fragment handshake",
			"vpnAddrs", hh.hostinfo.vpnAddrs, "error", err)
		return false
	}

	hh.outbound = outbound
	return true
}

// beginHandshake handles an incoming msg1 by creating a responder Machine and processing the first message.
func (m *kemHandshakeManager) beginHandshake(via ViaSender, packet []byte, h *header.H, in inboundInfo) {
	hm := m.hm
	f := hm.f
	cs := f.pki.getCertState()

	v := cs.DefaultVersion()
	if cs.GetCredential(v) == nil {
		f.l.Error("Unable to handshake with host because no certificate is available",
			"from", via, "certVersion", v)
		return
	}

	// h may be a fragment's header; packet is always the reassembled message.
	subtype := patternOf(h.Subtype)
	machine, err := handshake.NewMachine(
		v, cs.GetCredential,
		hm.certVerifier(), func() (uint32, error) { return generateIndex(f.l) },
		false, subtype,
	)
	if err != nil {
		f.l.Error("Failed to create handshake machine", "from", via, "error", err)
		return
	}

	response, result, err := machine.ProcessPacket(nil, packet)
	if err != nil {
		level := slog.LevelError
		if errors.Is(err, cert.ErrBlockListed) {
			level = slog.LevelDebug
			hm.metricRejectedBlocklisted.Inc(1)
		}
		f.l.Log(context.Background(), level, "Failed to process handshake packet", "from", via, "error", err)
		return
	}

	remoteCert := machine.PeerCert()
	if remoteCert == nil {
		f.l.Error("Handshake did not produce a peer certificate", "from", via)
		return
	}

	vpnAddrs, anyVpnAddrsInCommon, ok := hm.validatePeerCert(via, remoteCert)
	if !ok {
		return
	}

	// An initiator repeats msg1 until msg2 arrives; answer repeats with the original msg2.
	if existing := m.alreadyAnswered(vpnAddrs[0], packet[header.Len:]); existing != nil {
		m.answerAlreadySeen(via, existing, in)
		return
	}

	// A reassembled msg1 is owned exclusively; an unfragmented one aliases the listener's buffer.
	msg1 := packet[header.Len:]
	if !in.fragmented {
		msg1 = bytes.Clone(msg1)
	}

	hostinfo := &HostInfo{
		localIndexId:  machine.LocalIndex(),
		remoteIndexId: machine.RemoteIndex(),
		vpnAddrs:      vpnAddrs,
		relayState: RelayState{
			relays:         nil,
			relayForByAddr: map[netip.Addr]*Relay{},
			relayForByIdx:  map[uint32]*Relay{},
		},
	}
	hostinfo.SetRemotes(f.lightHouse.QueryCache(vpnAddrs))
	hostinfo.setHandshakeExchange(msg1, response)
	if !via.IsRelayed {
		hostinfo.SetRemote(via.UdpAddr)
	}

	msg := "Handshake message received"
	if !anyVpnAddrsInCommon {
		msg = "Handshake message received, but no vpnNetworks in common."
	}
	f.l.Info(msg,
		"vpnAddrs", vpnAddrs,
		"from", via,
		"certName", remoteCert.Certificate.Name(),
		"certVersion", remoteCert.Certificate.Version(),
		"fingerprint", remoteCert.Fingerprint,
		"issuer", remoteCert.Certificate.Issuer(),
		"initiatorIndex", hostinfo.remoteIndexId,
		"responderIndex", hostinfo.localIndexId,
		"handshake", mLogFields(uint64(machine.MessageIndex()), machine.Subtype()),
	)

	if result == nil {
		// Multi-message pattern: register the pending responder before sending msg2
		// so the peer's next message (e.g., msg3) can find it.
		hh := &kemHandshake{
			HandshakeHostInfo: HandshakeHostInfo{
				hostinfo:  hostinfo,
				machine:   machine,
				startTime: time.Now(),
			},
		}
		if existing, err := m.registerPendingResponder(hh); err != nil {
			if errors.Is(err, ErrAlreadySeen) {
				m.answerAlreadySeen(via, existing, in)
			} else {
				f.l.Error("Failed to register pending responder due to localIndex collision",
					"vpnAddrs", hostinfo.vpnAddrs,
					"from", via,
					"localIndex", hostinfo.localIndexId,
					"initiatorIndex", hostinfo.remoteIndexId,
					"responderIndex", hostinfo.localIndexId,
				)
			}
			return
		}
		m.sendHandshakeResponse(via, response, hostinfo, false, in)
		return
	}

	if m.finishResponder(via, nil, hostinfo, result, subtype, in) {
		m.sendHandshakeResponse(via, response, hostinfo, false, in)
	}
}

// registerPendingResponder inserts a populated responder kemHandshake into m.indexes
// after verifying no duplicate msg1 or local index collision raced with it.
func (m *kemHandshakeManager) registerPendingResponder(hh *kemHandshake) (*HostInfo, error) {
	hm := m.hm
	hostinfo := hh.hostinfo
	ex := hostinfo.handshakeExchange.Load()
	var msg1 []byte
	if ex != nil {
		msg1 = ex.req
	}

	hm.mainHostMap.RLock()
	defer hm.mainHostMap.RUnlock()
	m.Lock()
	defer m.Unlock()

	for _, existing := range hm.mainHostMap.unlockedGetHostList(hostinfo.vpnAddrs[0]) {
		if tex := existing.handshakeExchange.Load(); tex != nil && tex.subtype() == header.HandshakeIX1MLKEM && bytes.Equal(tex.req, msg1) {
			return existing, ErrAlreadySeen
		}
	}
	for _, pending := range m.indexes {
		if !pending.machine.Initiator() {
			if tex := pending.hostinfo.handshakeExchange.Load(); tex != nil && bytes.Equal(tex.req, msg1) {
				return pending.hostinfo, ErrAlreadySeen
			}
		}
	}

	if existing, found := hm.mainHostMap.Indexes[hostinfo.localIndexId]; found {
		return existing, ErrLocalIndexCollision
	}
	if _, loaded := hm.pendingIndexes.LoadOrStore(hostinfo.localIndexId, hh); loaded {
		return nil, ErrLocalIndexCollision
	}

	m.indexes[hostinfo.localIndexId] = hh
	return nil, nil
}

// finishResponder brings up the tunnel of a handshake we answered, once its Machine is done.
func (m *kemHandshakeManager) finishResponder(via ViaSender, hh *kemHandshake, hostinfo *HostInfo, result *handshake.Result, subtype header.MessageSubType, in inboundInfo) bool {
	hm := m.hm
	f := hm.f
	connState, err := newConnectionStateFromResult(result)
	if err != nil {
		f.l.Error("Discarding handshake with an invalid message index", "error", err, "vpnAddrs", hostinfo.vpnAddrs)
		return false
	}
	hostinfo.ConnectionState = connState
	hostinfo.lastHandshakeTime = result.HandshakeTime
	hostinfo.buildNetworks(f.myVpnNetworksTable, result.RemoteCert.Certificate)

	var allowed any
	if hh != nil {
		allowed = hh
	}
	existing, err := hm.checkAndCompleteFor(hostinfo, f, allowed)
	if err != nil {
		m.handleCheckAndCompleteError(err, existing, hostinfo, via, subtype, result.MessageIndex, in)
		return false
	}

	hostinfo.GetRemotes().RefreshFromHandshake(hostinfo.vpnAddrs)
	// Don't wait for UpdateWorker
	if f.lightHouse.IsAnyLighthouseAddr(hostinfo.vpnAddrs) {
		f.lightHouse.TriggerUpdate()
	}
	return true
}

// continueHandshake feeds a whole handshake message to the handshake pending under its index.
func (m *kemHandshakeManager) continueHandshake(via ViaSender, hh *kemHandshake, packet []byte, fragmented bool) {
	if !hh.machine.Initiator() {
		m.continueAsResponder(via, hh, packet, fragmented)
	} else {
		m.continueAsInitiator(via, hh, packet, fragmented)
	}
}

// continueAsResponder feeds an incoming continuation message (e.g., msg3) to a
// pending responder and brings the tunnel up once the handshake completes.
func (m *kemHandshakeManager) continueAsResponder(via ViaSender, hh *kemHandshake, packet []byte, fragmented bool) {
	hm := m.hm
	hh.Lock()
	defer hh.Unlock()
	if m.queryIndex(hh.hostinfo.localIndexId) != hh {
		return
	}

	hostinfo := hh.hostinfo
	if !hm.allowRemote(via, hostinfo.vpnAddrs) {
		return
	}

	response, result, err := hh.machine.ProcessPacket(nil, packet)
	if err != nil {
		if hh.machine.Failed() {
			hm.l.Warn("Failed to process handshake packet, abandoning",
				"vpnAddrs", hostinfo.vpnAddrs, "from", via, "error", err)
			m.deleteHostInfo(hostinfo)
		} else {
			hm.l.Debug("Failed to process handshake packet",
				"vpnAddrs", hostinfo.vpnAddrs, "from", via, "error", err)
		}
		return
	}
	if result == nil {
		if response != nil {
			m.sendHandshakeResponse(via, response, hostinfo, false, inboundInfo{fragmented: fragmented, validated: true})
		}
		return
	}

	defer m.deleteHostInfo(hostinfo)

	// The initiator sent this message on the path msg2 got through, so use that path.
	// If relayed, clear any direct remote learned from msg1 so traffic goes via the relay.
	if !via.IsRelayed {
		hostinfo.SetRemote(via.UdpAddr)
	} else {
		hostinfo.remote.Store(nil)
		hostinfo.relayState.InsertRelayTo(via.relayHI.vpnAddrs[0])
	}
	if !m.finishResponder(via, hh, hostinfo, result, hh.machine.Subtype(), inboundInfo{fragmented: fragmented, validated: true}) {
		return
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
		"handshake", mLogFields(uint64(hh.machine.MessageIndex()), hh.machine.Subtype()),
		"durationNs", time.Since(hh.startTime).Nanoseconds(),
	)

	// Confirm the tunnel to the initiator immediately in case there is no traffic yet.
	m.sendTest(hostinfo, header.TestReply)
}

// continueAsInitiator feeds an incoming packet to an initiator's pending handshake Machine.
func (m *kemHandshakeManager) continueAsInitiator(via ViaSender, hh *kemHandshake, packet []byte, fragmented bool) {
	hm := m.hm
	f := hm.f

	hh.Lock()
	defer hh.Unlock()

	if m.queryIndex(hh.hostinfo.localIndexId) != hh {
		return
	}

	hostinfo := hh.hostinfo
	if !hm.allowRemote(via, hostinfo.vpnAddrs) {
		return
	}

	machine := hh.machine
	if machine == nil {
		f.l.Error("No handshake machine available for continuation",
			"vpnAddrs", hostinfo.vpnAddrs, "from", via)
		m.deleteHostInfo(hostinfo)
		return
	}

	if hh.phase() == phaseConfirming {
		// Machine is already complete; ignore late copies of earlier messages.
		return
	}

	response, result, err := machine.ProcessPacket(nil, packet)
	if err != nil {
		if errors.Is(err, cert.ErrBlockListed) {
			hm.metricRejectedBlocklisted.Inc(1)
		}
		if machine.Failed() {
			f.l.Warn("Failed to process handshake packet, abandoning",
				"vpnAddrs", hostinfo.vpnAddrs, "from", via, "error", err)
			m.deleteHostInfo(hostinfo)
		} else {
			f.l.Debug("Failed to process handshake packet",
				"vpnAddrs", hostinfo.vpnAddrs, "from", via, "error", err)
		}
		return
	}

	if result == nil {
		// Pattern has more messages; promote any outgoing message to be retried on this return path.
		if response != nil {
			if err := m.setOutbound(hh, response, via, fragmented); err != nil {
				f.l.Error("Failed to send handshake message, abandoning",
					"vpnAddrs", hostinfo.vpnAddrs, "from", via, "error", err)
				m.deleteHostInfo(hostinfo)
				return
			}
			m.sendOutbound(hh)
		}
		return
	}

	// Handshake complete; build the ConnectionState now that we have keys and a verified peer cert.
	cs, err := newConnectionStateFromResult(result)
	if err != nil {
		f.l.Error("Discarding handshake with an invalid message index", "error", err, "vpnAddrs", hostinfo.vpnAddrs)
		m.deleteHostInfo(hostinfo)
		return
	}
	hostinfo.ConnectionState = cs

	remoteCert := result.RemoteCert
	if remoteCert == nil {
		f.l.Error("Handshake completed without peer certificate", "vpnAddrs", hostinfo.vpnAddrs, "from", via)
		m.deleteHostInfo(hostinfo)
		return
	}

	vpnNetworks := remoteCert.Certificate.Networks()
	requestedVpnAddr := hostinfo.vpnAddrs[0]
	hostinfo.remoteIndexId = result.RemoteIndex
	hostinfo.lastHandshakeTime = result.HandshakeTime

	if !via.IsRelayed {
		hostinfo.SetRemote(via.UdpAddr)
	} else {
		hostinfo.relayState.InsertRelayTo(via.relayHI.vpnAddrs[0])
	}

	// Verify correct host responded (initiator check)
	vpnAddrs := make([]netip.Addr, len(vpnNetworks))
	correctHostResponded := false
	anyVpnAddrsInCommon := false
	hsField := mLogFields(uint64(machine.MessageIndex()), machine.Subtype())
	for i, network := range vpnNetworks {
		if f.myVpnAddrsTable.Contains(network.Addr()) {
			f.l.Error("Refusing to handshake with myself",
				"vpnNetworks", vpnNetworks,
				"from", via,
				"certName", remoteCert.Certificate.Name(),
				"certVersion", remoteCert.Certificate.Version(),
				"fingerprint", remoteCert.Fingerprint,
				"issuer", remoteCert.Certificate.Issuer(),
				"handshake", hsField,
			)
			m.deleteHostInfo(hostinfo)
			return
		}
		vpnAddrs[i] = network.Addr()
		if hostinfo.vpnAddrs[0] == network.Addr() {
			correctHostResponded = true
		}
		if f.myVpnNetworksTable.Contains(network.Addr()) {
			anyVpnAddrsInCommon = true
		}
	}

	if !correctHostResponded {
		f.l.Info("Incorrect host responded to handshake",
			"intendedVpnAddrs", hostinfo.vpnAddrs,
			"haveVpnNetworks", vpnNetworks,
			"from", via,
			"certName", remoteCert.Certificate.Name(),
			"certVersion", remoteCert.Certificate.Version(),
			"fingerprint", remoteCert.Fingerprint,
			"issuer", remoteCert.Certificate.Issuer(),
			"handshake", hsField,
		)

		m.deleteHostInfo(hostinfo)
		m.startHandshake(hostinfo.vpnAddrs[0], func(newHH *HandshakeHostInfo) {
			newHH.hostinfo.GetRemotes().BlockRemote(via)
			newHH.packetStore = hh.packetStore
			hh.packetStore = []*cachedPacket{}
		})
		// Only send CloseTunnel when the responder already has a live tunnel; if response != nil,
		// we never sent our final message so the responder has no tunnel and will just expire.
		if response == nil {
			hostinfo.vpnAddrs = vpnAddrs
			f.sendCloseTunnel(hostinfo)
		}
		return
	}

	confirming := machine.NeedsConfirmation()
	if confirming {
		// Pattern ends with an initiator message; resend it until a packet from the peer decrypts on the tunnel.
		if err := m.setOutbound(hh, response, via, fragmented); err != nil {
			f.l.Error("Failed to send handshake message, abandoning",
				"vpnAddrs", hostinfo.vpnAddrs, "from", via, "error", err)
			m.deleteHostInfo(hostinfo)
			return
		}
	}

	hostinfo.vpnAddrs = vpnAddrs
	hostinfo.buildNetworks(f.myVpnNetworksTable, remoteCert.Certificate)

	if confirming {
		// Send the final handshake message before complete publishes the tunnel to mainHostMap
		// so concurrent TUN traffic and cached packets do not race ahead of it.
		m.sendOutbound(hh)
	}

	m.complete(hh, f)

	duration := time.Since(hh.startTime).Nanoseconds()
	msg := "Handshake message received"
	if !anyVpnAddrsInCommon {
		msg = "Handshake message received, but no vpnNetworks in common."
	}
	f.l.Info(msg,
		"vpnAddrs", vpnAddrs,
		"from", via,
		"certName", remoteCert.Certificate.Name(),
		"certVersion", remoteCert.Certificate.Version(),
		"fingerprint", remoteCert.Fingerprint,
		"issuer", remoteCert.Certificate.Issuer(),
		"initiatorIndex", result.LocalIndex,
		"responderIndex", result.RemoteIndex,
		"handshake", hsField,
		"durationNs", duration,
		"sentCachedPackets", len(hh.packetStore),
	)

	if confirming {
		m.OutboundHandshakeTimer.Add(outboundRetry{vpnAddr: requestedVpnAddr, attempt: hh.attempt, confirmingIndex: hostinfo.localIndexId}, hm.config.tryInterval)
	}

	hm.flushPacketStore(hostinfo, hh.packetStore)

	hostinfo.GetRemotes().RefreshFromHandshake(vpnAddrs)
	f.metricHandshakes.Update(duration)

	// Don't wait for UpdateWorker
	if f.lightHouse.IsAnyLighthouseAddr(vpnAddrs) {
		f.lightHouse.TriggerUpdate()
	}
}

// sendHandshakeResponse sends a handshake response via the appropriate transport.
func (m *kemHandshakeManager) sendHandshakeResponse(via ViaSender, msg []byte, hostinfo *HostInfo, cached bool, in inboundInfo) {
	if msg == nil {
		return
	}

	f := m.hm.f
	subtype := header.MessageSubType(msg[1])

	logFields := []any{
		"vpnAddrs", hostinfo.vpnAddrs,
		"handshake", mLogFields(2, subtype),
		"cached", cached,
		"initiatorIndex", hostinfo.remoteIndexId,
		"responderIndex", hostinfo.localIndexId,
	}
	if cs := hostinfo.ConnectionState; cs != nil && cs.peerCert != nil {
		peerCert := cs.peerCert
		logFields = append(logFields,
			"certName", peerCert.Certificate.Name(),
			"certVersion", peerCert.Certificate.Version(),
			"fingerprint", peerCert.Fingerprint,
			"issuer", peerCert.Certificate.Issuer(),
		)
	}

	send, err := m.sendTo(via)
	if err != nil {
		f.l.Error("Failed to send handshake message", append(logFields, "error", err)...)
		return
	}
	if via.IsRelayed {
		logFields = append(logFields, "relay", via.relayHI.vpnAddrs[0])
	} else {
		logFields = append(logFields, "from", via)
	}

	if via.IsRelayed {
		hostinfo.relayState.InsertRelayTo(via.relayHI.vpnAddrs[0])
		via.relayHI.relayState.UpdateRelayForByIdxState(via.relay.LocalIndex, Established)
	}
	cookieSent, err := m.transmitResponse(via, msg, hostinfo, send, in)
	if err != nil {
		f.l.Error("Failed to send handshake message", append(logFields, "error", err)...)
		return
	}
	if cookieSent {
		f.l.Debug("Handshake response exceeds the amplification budget, asking the initiator to show its address", logFields...)
		return
	}
	f.l.Info("Handshake message sent", logFields...)
}

// answerAlreadySeen answers a repeat of the msg1 existing answered (either a live
// tunnel or a pending responder waiting for its follow-up message) arriving by via.
func (m *kemHandshakeManager) answerAlreadySeen(via ViaSender, existing *HostInfo, in inboundInfo) {
	hm := m.hm
	f := hm.f
	if !hm.allowRemote(via, existing.vpnAddrs) {
		return
	}
	// A pending responder still waiting for its follow-up message has no tunnel to move or test yet.
	if existing.ConnectionState != nil && existing.SetRemoteIfPreferred(hm.mainHostMap, via) {
		f.SendMessageToVpnAddr(header.Test, header.TestRequest, existing.vpnAddrs[0], []byte(""), make([]byte, 12, 12), make([]byte, mtu))
	}
	if ex := existing.handshakeExchange.Load(); ex != nil && ex.resp != nil {
		m.sendHandshakeResponse(via, ex.resp, existing, true, in)
	}
}

func (m *kemHandshakeManager) handleCheckAndCompleteError(err error, existing, hostinfo *HostInfo, via ViaSender, subtype header.MessageSubType, stage uint64, in inboundInfo) {
	if m.hm.logCheckAndCompleteError(err, existing, hostinfo, via, subtype, stage) {
		m.answerAlreadySeen(via, existing, in)
	}
}

// alreadyAnswered returns the responder HostInfo that already answered msg1
// (either a live tunnel in mainHostMap or a pending responder in m.indexes), or nil.
func (m *kemHandshakeManager) alreadyAnswered(addr netip.Addr, msg1 []byte) *HostInfo {
	hm := m.hm
	hm.mainHostMap.RLock()
	for _, hostinfo := range hm.mainHostMap.unlockedGetHostList(addr) {
		if ex := hostinfo.handshakeExchange.Load(); ex != nil && ex.subtype() == header.HandshakeIX1MLKEM && bytes.Equal(ex.req, msg1) {
			hm.mainHostMap.RUnlock()
			return hostinfo
		}
	}
	hm.mainHostMap.RUnlock()

	m.RLock()
	defer m.RUnlock()
	for _, hh := range m.indexes {
		if !hh.machine.Initiator() {
			if ex := hh.hostinfo.handshakeExchange.Load(); ex != nil && bytes.Equal(ex.req, msg1) {
				return hh.hostinfo
			}
		}
	}
	return nil
}

// expirePendingResponders drops pending responders that never received their follow-up message.
func (m *kemHandshakeManager) expirePendingResponders(now time.Time) {
	m.Lock()
	defer m.Unlock()
	timeout := hsTimeout(m.hm.config.retries, m.hm.config.tryInterval)
	for idx, hh := range m.indexes {
		if !hh.machine.Initiator() && now.After(hh.startTime.Add(timeout)) {
			delete(m.indexes, idx)
			m.hm.pendingIndexes.CompareAndDelete(idx, hh)
		}
	}
}
