package nebula

import (
	"bytes"
	"context"
	"errors"
	"log/slog"
	"net/netip"
	"slices"
	"sync"
	"sync/atomic"
	"time"

	"github.com/slackhq/nebula/cert"
	"github.com/slackhq/nebula/handshake"
	"github.com/slackhq/nebula/handshake/fragment"
	"github.com/slackhq/nebula/header"
)

// hybridOutbound is a pending 4-message IX1+MLKEM initiator handshake.
type hybridOutbound struct {
	HandshakeHostInfo

	attempt  uint64           // Monotonic outbound attempt ID
	outbound *outboundMessage // Current outbound message (msg1 broadcast or msg3 on return path)

	// ignoredRemotes are UDP addresses skipped for this handshake attempt after an
	// unauthenticated wrong-host or self-cert msg2 (IX1+MLKEM msg2 does not yet
	// prove possession of the responder's static key). Kept per-attempt rather than
	// calling RemoteList.BlockRemote so a spoofed msg2 cannot permanently blackhole
	// a real peer's address in the shared RemoteList.
	ignoredRemotes []netip.AddrPort

	fragPeerState
}

// awaitingMsg4 reports whether the initiator has processed a valid msg2 and is
// retrying msg3 on the bound return path while waiting for msg4.
func (hh *hybridOutbound) awaitingMsg4() bool {
	return hh.outbound != nil && hh.outbound.sendOnReturnPath != nil
}

// hybridResponder is a pending 4-message IX1+MLKEM responder waiting for msg3.
// Unlike outbound handshakes, no HostInfo or RemoteList entry is created until
// msg3 proves possession of the initiator's keys.
type hybridResponder struct {
	sync.Mutex

	startTime      time.Time
	localIndex     uint32
	remoteIndex    uint32
	handshakeTime  uint64
	vpnAddrs       []netip.Addr
	machine        *handshake.Machine
	msg1           []byte // Initiator's msg1 body (stripped of header), immutable
	msg2           []byte // Responder's msg2 wire packet (with header), immutable
	nextSymbol     atomic.Uint32
	fragSlot       fragSlot // Single reassembly slot: only remoteIndex ever sends msg3
	initialRemote  netip.AddrPort
	initialRelayed bool
}

// snapshotHostInfo builds a lightweight read-only HostInfo view for control
// inspection (ForEachIndex / QueryIndex) without mutating shared hostmap or lighthouse state.
func (pr *hybridResponder) snapshotHostInfo() *HostInfo {
	hi := &HostInfo{
		localIndexId:      pr.localIndex,
		remoteIndexId:     pr.remoteIndex,
		lastHandshakeTime: pr.handshakeTime,
		vpnAddrs:          pr.vpnAddrs,
	}
	if !pr.initialRelayed && pr.initialRemote.IsValid() {
		addr := pr.initialRemote
		hi.remote.Store(&addr)
	}
	return hi
}

// msg3Assembly returns the single reassembly assembly for msg3 fragments from
// this responder's initiator, resetting it if MsgLen changes.
func (pr *hybridResponder) msg3Assembly(fh fragment.Header) *fragment.Assembly {
	if pr.fragSlot.a != nil && pr.fragSlot.fragID == fh.FragID && pr.fragSlot.msgLen == fh.MsgLen {
		return pr.fragSlot.a
	}
	a, err := fragment.NewAssembly(fh)
	if err != nil {
		return nil
	}
	pr.fragSlot = fragSlot{fragID: fh.FragID, msgLen: fh.MsgLen, a: a}
	return a
}

// hybridHandshakeManager handles 4-message hybrid Noise IX1+MLKEM handshakes
// (HandshakeIX1MLKEM / HandshakeIX1MLKEMFragmented).
//
// Outbound initiators and pending responders are tracked in separate maps and
// structs so neither side pays for or locks around the other's invariants.
type hybridHandshakeManager struct {
	hm *HandshakeManager

	// Mutex for interacting with outbound and responder maps.
	// Lock order: hh/pr.Lock -> mainHostMap -> hybrid.Lock -> lightHouse -> RemoteList.
	sync.RWMutex
	outboundByVpn         map[netip.Addr]*hybridOutbound
	outboundByIndex       map[uint32]*hybridOutbound
	respondersByIndex     map[uint32]*hybridResponder
	respondersByInitiator map[uint32][]*hybridResponder
	attempts              uint64

	OutboundHandshakeTimer *LockingTimerWheel[outboundRetry]

	fragTransport
}

func newHybridHandshakeManager(hm *HandshakeManager) *hybridHandshakeManager {
	m := &hybridHandshakeManager{
		hm:                     hm,
		outboundByVpn:          map[netip.Addr]*hybridOutbound{},
		outboundByIndex:        map[uint32]*hybridOutbound{},
		respondersByIndex:      map[uint32]*hybridResponder{},
		respondersByInitiator:  map[uint32][]*hybridResponder{},
		OutboundHandshakeTimer: NewLockingTimerWheel[outboundRetry](hm.config.tryInterval, hsTimeout(hm.config.retries, hm.config.tryInterval)),
	}
	m.initFragmentTransport(hm.config.fragment)
	return m
}

func (m *hybridHandshakeManager) tick(now time.Time) {
	m.nextOutboundTimerTick(now)
	m.tickFragmentTransport(now)
	m.expirePendingResponders(now)
}

func (m *hybridHandshakeManager) nextOutboundTimerTick(now time.Time) {
	m.OutboundHandshakeTimer.Advance(now)
	for {
		r, has := m.OutboundHandshakeTimer.Purge()
		if !has {
			break
		}
		m.handleOutbound(r, false)
	}
}

func (m *hybridHandshakeManager) handleIncoming(via ViaSender, packet []byte, h *header.H) {
	if h.Subtype == header.HandshakeIX1MLKEMFragmented {
		if m.fragConfig().mode == fragmentNever {
			m.hm.l.Debug("dropping fragmented handshake, handshakes.fragment is never", "from", via)
			return
		}
		if msg, in, ok := m.reassemble(via, packet, h); ok {
			m.handleMessage(via, msg, h, in)
		}
		return
	}
	m.handleMessage(via, packet, h, inboundInfo{validated: via.IsRelayed, received: len(packet)})
}

func (m *hybridHandshakeManager) handleMessage(via ViaSender, packet []byte, h *header.H, in inboundInfo) {
	if h.MessageCounter == 1 {
		m.handleMsg1(via, packet, h, in)
		return
	}

	// Continuation messages route by pending index regardless of the unauthenticated
	// wire counter: a pending responder expects msg3 and a pending initiator expects
	// msg2 or msg4.
	if pr := m.queryResponderByIndex(h.RemoteIndex); pr != nil {
		m.handleMsg3(via, pr, packet, in.fragmented)
		return
	}
	if hh := m.queryOutboundByIndex(h.RemoteIndex); hh != nil {
		m.handleInitiatorContinuation(via, hh, packet)
		return
	}

	// A completed responder may receive a repeat of msg3 if msg4 was lost.
	if h.MessageCounter == 3 {
		if existing := m.hm.mainHostMap.QueryIndex(h.RemoteIndex); existing != nil {
			if ex := existing.handshakeExchange.Load(); ex != nil &&
				ex.subtype() == header.HandshakeIX1MLKEM &&
				bytes.Equal(ex.req, packet[header.Len:]) {
				m.answerRepeatMsg3(via, existing, ex.resp)
			}
		}
	}
}

// Outbound initiator flow

func (m *hybridHandshakeManager) startHandshake(vpnAddr netip.Addr, cacheCb func(*HandshakeHostInfo)) *HostInfo {
	hm := m.hm
	m.Lock()

	if hh, ok := m.outboundByVpn[vpnAddr]; ok {
		if cacheCb != nil {
			cacheCb(&hh.HandshakeHostInfo)
		}
		m.Unlock()
		return hh.hostinfo
	}

	hh := m.unlockedNewOutbound(vpnAddr, hm.lightHouse.QueryCache([]netip.Addr{vpnAddr}), time.Now(), 0)
	hm.metricInitiated.Inc(1)

	if cacheCb != nil {
		cacheCb(&hh.HandshakeHostInfo)
	}

	_, doTrigger := hm.lightHouse.GetStaticHostList()[vpnAddr]
	if !doTrigger {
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
	hh.hostinfo.remotes.ResolveHostnames()
	return hh.hostinfo
}

// unlockedNewOutbound creates and registers a new pending hybrid initiator handshake.
// Callers must hold m.Lock() and ensure m.outboundByVpn[vpnAddr] is absent.
func (m *hybridHandshakeManager) unlockedNewOutbound(vpnAddr netip.Addr, remotes *RemoteList, startTime time.Time, counter int64) *hybridOutbound {
	m.attempts++
	hh := &hybridOutbound{
		HandshakeHostInfo: HandshakeHostInfo{
			hostinfo:  newOutboundHostInfo(vpnAddr, remotes),
			startTime: startTime,
			counter:   counter,
		},
		attempt: m.attempts,
	}
	m.outboundByVpn[vpnAddr] = hh
	m.OutboundHandshakeTimer.Add(outboundRetry{vpnAddr: vpnAddr, attempt: hh.attempt}, m.hm.config.tryInterval*time.Duration(max(counter, 1)))
	return hh
}

// restartHandshake atomically replaces hh with a fresh initiator attempt carrying its
// retry budget, queued packets, and ignored remotes (adding ignoreRemote if valid), or
// times it out once retries are exhausted.
// Callers must hold hh.Lock().
func (m *hybridHandshakeManager) restartHandshake(hh *hybridOutbound, ignoreRemote netip.AddrPort) {
	vpnAddr := hh.hostinfo.vpnAddrs[0]
	if hh.counter >= m.hm.config.retries {
		m.timeoutHandshake(hh, vpnAddr)
		return
	}

	m.Lock()
	if m.outboundByVpn[vpnAddr] != hh {
		m.Unlock()
		return
	}
	remotes := hh.hostinfo.remotes
	m.unlockedDeleteOutbound(hh)
	newHH := m.unlockedNewOutbound(vpnAddr, remotes, hh.startTime, hh.counter)
	newHH.initiatingVersionOverride = hh.initiatingVersionOverride
	newHH.packetStore = hh.packetStore
	hh.packetStore = nil
	newHH.ignoredRemotes = hh.ignoredRemotes
	hh.ignoredRemotes = nil
	if ignoreRemote.IsValid() && !slices.Contains(newHH.ignoredRemotes, ignoreRemote) {
		newHH.ignoredRemotes = append(newHH.ignoredRemotes, ignoreRemote)
	}
	m.Unlock()

	m.hm.lightHouse.QueryServer(vpnAddr)
	remotes.ResolveHostnames()
}

func (m *hybridHandshakeManager) handshakeForRetry(retryAttempt outboundRetry, lighthouseTriggered bool) *hybridOutbound {
	m.RLock()
	defer m.RUnlock()
	hh := m.outboundByVpn[retryAttempt.vpnAddr]
	if hh == nil || (!lighthouseTriggered && hh.attempt != retryAttempt.attempt) {
		return nil
	}
	return hh
}

func (m *hybridHandshakeManager) handleOutbound(retryAttempt outboundRetry, lighthouseTriggered bool) {
	hh := m.handshakeForRetry(retryAttempt, lighthouseTriggered)
	if hh == nil {
		return
	}
	hh.Lock()
	defer hh.Unlock()

	if m.queryOutboundByVpn(retryAttempt.vpnAddr) != hh {
		return
	}
	if lighthouseTriggered && hh.awaitingMsg4() {
		// Lighthouse triggers carry new addresses for the peer, which aren't used once bound to a return path.
		return
	}

	if hh.counter >= m.hm.config.retries {
		m.timeoutHandshake(hh, retryAttempt.vpnAddr)
		return
	}

	hh.counter++

	if hh.outbound == nil {
		if !m.buildMsg1(hh) {
			if hh.machine != nil {
				m.deleteOutbound(hh)
				return
			}
			m.OutboundHandshakeTimer.Add(retryAttempt, m.hm.config.tryInterval*time.Duration(hh.counter))
			return
		}
	}

	if hh.awaitingMsg4() {
		m.retryReturnPath(hh, retryAttempt)
	} else {
		m.retryBroadcast(hh, retryAttempt, lighthouseTriggered)
	}
}

func (m *hybridHandshakeManager) timeoutHandshake(hh *hybridOutbound, vpnIp netip.Addr) {
	hm := m.hm
	fields := []any{
		"udpAddrs", hh.hostinfo.remotes.CopyAddrs(hm.mainHostMap.GetPreferredRanges()),
		"initiatorIndex", hh.hostinfo.localIndexId,
		"durationNs", time.Since(hh.startTime).Nanoseconds(),
	}
	if hh.machine != nil {
		fields = append(fields, "handshake", mLogFields(uint64(hh.machine.MessageIndex()), hh.machine.Subtype()))
	}
	hh.hostinfo.logger(hm.l).Info("Handshake timed out", fields...)
	hm.metricTimedOut.Inc(1)
	m.deleteOutbound(hh)
	hm.maybeMarkECMPDown(vpnIp)
}

func (m *hybridHandshakeManager) buildMsg1(hh *hybridOutbound) bool {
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
		hm.certVerifier(), func() (uint32, error) { return m.allocateOutboundIndex(hh) },
		true, header.HandshakeIX1MLKEM,
	)
	if err != nil {
		hm.f.l.Error("Failed to create handshake machine",
			"vpnAddrs", hh.hostinfo.vpnAddrs, "error", err)
		return false
	}

	hh.machine = machine
	msg, err := machine.Initiate(nil)
	if err != nil {
		hm.f.l.Error("Failed to initiate handshake",
			"vpnAddrs", hh.hostinfo.vpnAddrs, "error", err)
		return false
	}

	outbound, err := m.newOutbound(msg, hh.hostinfo.localIndexId, nil)
	if err != nil {
		hm.f.l.Error("Failed to fragment handshake",
			"vpnAddrs", hh.hostinfo.vpnAddrs, "error", err)
		return false
	}

	hh.outbound = outbound
	return true
}

func (m *hybridHandshakeManager) retryBroadcast(hh *hybridOutbound, retryAttempt outboundRetry, lighthouseTriggered bool) {
	hm := m.hm
	vpnIp := retryAttempt.vpnAddr
	hostinfo := hh.hostinfo

	remotes := hostinfo.remotes.CopyAddrs(hm.mainHostMap.GetPreferredRanges())
	remotesHaveChanged := !slices.Equal(remotes, hh.lastRemotes)

	if lighthouseTriggered && !remotesHaveChanged {
		return
	}

	hsFields := mLogFields(uint64(hh.machine.MessageIndex()), hh.outbound.wireSubtype(hh.machine.Subtype()))
	hh.lastRemotes = remotes

	if len(remotes) <= 1 && hh.counter == 5 {
		hm.lightHouse.QueryServer(vpnIp)
	}

	now, later, err := hh.outbound.packets()
	if err != nil {
		hostinfo.logger(hm.l).Error("Failed to fragment handshake", "error", err)
		m.OutboundHandshakeTimer.Add(retryAttempt, hm.config.tryInterval*time.Duration(hh.counter))
		return
	}

	wanted := m.outboundRepairWanted(hh, hh.outbound)
	var sentTo []netip.AddrPort
	hostinfo.remotes.ForEach(hm.mainHostMap.GetPreferredRanges(), func(addr netip.AddrPort, _ bool) {
		if slices.Contains(hh.ignoredRemotes, addr) {
			return
		}
		sendErr := m.sendFragmented(hm, now, later, func(p []byte) error {
			return hm.outside.WriteTo(p, addr)
		}, wanted)
		if sendErr != nil {
			level := slog.LevelDebug
			if remotesHaveChanged {
				level = slog.LevelError
			}
			hostinfo.logger(hm.l).Log(context.Background(), level, "Failed to send handshake message",
				"udpAddr", addr,
				"initiatorIndex", hostinfo.localIndexId,
				"handshake", hsFields,
				"error", sendErr,
			)
		} else {
			sentTo = append(sentTo, addr)
		}
	})
	hm.f.relayManager.StartRelays(hm.f, vpnIp, hostinfo, &hh.lastRelays, func(send func([]byte) error) error {
		return m.sendFragmented(hm, now, later, send, wanted)
	})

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

	if !lighthouseTriggered {
		m.OutboundHandshakeTimer.Add(retryAttempt, hm.config.tryInterval*time.Duration(hh.counter))
	}
}

// retryReturnPath resends msg3 over the return path the responder answered on.
func (m *hybridHandshakeManager) retryReturnPath(hh *hybridOutbound, retryAttempt outboundRetry) {
	hm := m.hm
	if hm.l.Enabled(context.Background(), slog.LevelDebug) {
		hh.hostinfo.logger(hm.l).Debug("Resending handshake message, not answered yet",
			"attempts", hh.counter,
			"handshake", mLogFields(uint64(hh.machine.MessageIndex()), hh.machine.Subtype()),
		)
	}
	m.sendOutbound(hh)
	m.OutboundHandshakeTimer.Add(retryAttempt, hm.config.tryInterval*time.Duration(hh.counter))
}

// setOutbound replaces hh's outbound message with msg3, bound to the return path via.
func (m *hybridHandshakeManager) setOutbound(hh *hybridOutbound, msg []byte, via ViaSender) error {
	send, err := m.hm.sendTo(via)
	if err != nil {
		return err
	}
	outbound, err := m.newOutbound(msg, hh.hostinfo.localIndexId, send)
	if err != nil {
		return err
	}
	if hh.outbound != nil {
		hh.outbound.replaced.Store(true)
	}
	hh.outbound = outbound
	// The previous message was answered, so the retry count and wait start over.
	hh.counter = 1
	return nil
}

func (m *hybridHandshakeManager) sendOutbound(hh *hybridOutbound) {
	if hh.outbound == nil || hh.outbound.sendOnReturnPath == nil {
		return
	}
	now, later, err := hh.outbound.packets()
	if err != nil {
		hh.hostinfo.logger(m.hm.l).Debug("Failed to send handshake message", "error", err)
		return
	}
	if err := m.sendFragmented(m.hm, now, later, hh.outbound.sendOnReturnPath, m.outboundRepairWanted(hh, hh.outbound)); err != nil {
		hh.hostinfo.logger(m.hm.l).Debug("Failed to send handshake message", "error", err)
	}
}

func (m *hybridHandshakeManager) outboundRepairWanted(hh *hybridOutbound, msg *outboundMessage) func() bool {
	idx := hh.hostinfo.localIndexId
	return func() bool {
		if msg != nil && msg.replaced.Load() {
			return false
		}
		return m.queryOutboundByIndex(idx) == hh
	}
}

func (m *hybridHandshakeManager) responderRepairWanted(pr *hybridResponder) func() bool {
	return func() bool {
		return m.queryResponderByIndex(pr.localIndex) == pr
	}
}

func (m *hybridHandshakeManager) relayEstablished(target, relayAddr netip.Addr, send func([]byte) error) {
	hh := m.queryOutboundByVpn(target)
	if hh == nil {
		return
	}
	hh.Lock()
	defer hh.Unlock()
	// Only msg1 is sent on a newly established relay; msg3 stays bound to the responder's return path.
	if m.queryOutboundByVpn(target) != hh || hh.outbound == nil || hh.awaitingMsg4() {
		return
	}
	now, later, err := hh.outbound.packets()
	if err != nil {
		return
	}
	hh.hostinfo.logger(m.hm.l).Info("Send handshake via new relay", "relay", relayAddr)
	if err := m.sendFragmented(m.hm, now, later, send, m.outboundRepairWanted(hh, hh.outbound)); err != nil {
		hh.hostinfo.logger(m.hm.l).Debug("Failed to send handshake via new relay", "relay", relayAddr, "error", err)
	}
}

func (m *hybridHandshakeManager) handleInitiatorContinuation(via ViaSender, hh *hybridOutbound, packet []byte) {
	hh.Lock()
	defer hh.Unlock()

	if m.queryOutboundByIndex(hh.hostinfo.localIndexId) != hh {
		return
	}
	if !m.hm.allowRemote(via, hh.hostinfo.vpnAddrs) {
		return
	}
	if !via.IsRelayed && slices.Contains(hh.ignoredRemotes, via.UdpAddr) {
		return
	}
	if hh.machine == nil {
		m.hm.f.l.Error("No handshake machine available for continuation",
			"vpnAddrs", hh.hostinfo.vpnAddrs, "from", via)
		m.deleteOutbound(hh)
		return
	}

	if !hh.awaitingMsg4() {
		m.handleMsg2Locked(via, hh, packet)
	} else {
		m.handleMsg4Locked(via, hh, packet)
	}
}

// handleMsg2Locked processes msg2 for a hybrid initiator.
// Because IX1+MLKEM msg2 does not prove possession of the responder's static key
// yet, peer cert mismatches or self-certs must NOT mutate the shared RemoteList;
// instead we restart the attempt and ignore via only for the new attempt.
func (m *hybridHandshakeManager) handleMsg2Locked(via ViaSender, hh *hybridOutbound, packet []byte) {
	hm := m.hm
	f := hm.f
	hostinfo := hh.hostinfo
	machine := hh.machine

	response, result, err := machine.ProcessPacket(nil, packet)
	if err != nil {
		if errors.Is(err, cert.ErrBlockListed) {
			hm.metricRejectedBlocklisted.Inc(1)
		}
		if machine.Failed() {
			f.l.Warn("Failed to process handshake packet, abandoning",
				"vpnAddrs", hostinfo.vpnAddrs, "from", via, "error", err)
			m.deleteOutbound(hh)
		} else {
			f.l.Debug("Failed to process handshake packet",
				"vpnAddrs", hostinfo.vpnAddrs, "from", via, "error", err)
		}
		return
	}
	if result != nil {
		// IX1+MLKEM never completes on msg2.
		return
	}

	var ignore netip.AddrPort
	if !via.IsRelayed {
		ignore = via.UdpAddr
	}
	hsField := mLogFields(uint64(machine.MessageIndex()), machine.Subtype())

	if remoteCert := machine.PeerCert(); remoteCert != nil {
		vpnAddrs, _, ok := hm.extractPeerVpnAddrs(via, remoteCert, "handshake", hsField)
		if !ok {
			m.restartHandshake(hh, ignore)
			return
		}
		if !slices.Contains(vpnAddrs, hostinfo.vpnAddrs[0]) {
			f.l.Info("Incorrect host responded to handshake",
				"intendedVpnAddrs", hostinfo.vpnAddrs,
				"haveVpnNetworks", remoteCert.Certificate.Networks(),
				"from", via,
				"certName", remoteCert.Certificate.Name(),
				"certVersion", remoteCert.Certificate.Version(),
				"fingerprint", remoteCert.Fingerprint,
				"issuer", remoteCert.Certificate.Issuer(),
				"handshake", hsField,
			)
			m.restartHandshake(hh, ignore)
			return
		}
	}

	if response != nil {
		if err := m.setOutbound(hh, response, via); err != nil {
			f.l.Error("Failed to send handshake message, abandoning",
				"vpnAddrs", hostinfo.vpnAddrs, "from", via, "error", err)
			m.deleteOutbound(hh)
			return
		}
		m.sendOutbound(hh)
	}
}

// handleMsg4Locked processes the responder's confirmation (msg4), completing
// the hybrid initiator handshake and promoting the tunnel into mainHostMap.
func (m *hybridHandshakeManager) handleMsg4Locked(via ViaSender, hh *hybridOutbound, packet []byte) {
	hm := m.hm
	f := hm.f
	hostinfo := hh.hostinfo
	machine := hh.machine

	_, result, err := machine.ProcessPacket(nil, packet)
	if err != nil {
		if errors.Is(err, cert.ErrBlockListed) {
			hm.metricRejectedBlocklisted.Inc(1)
		}
		if machine.Failed() {
			f.l.Warn("Failed to process handshake packet, abandoning",
				"vpnAddrs", hostinfo.vpnAddrs, "from", via, "error", err)
			m.deleteOutbound(hh)
		} else {
			f.l.Debug("Failed to process handshake packet",
				"vpnAddrs", hostinfo.vpnAddrs, "from", via, "error", err)
		}
		return
	}
	if result == nil {
		return
	}

	cs, err := newConnectionStateFromResult(result)
	if err != nil {
		f.l.Error("Discarding handshake with an invalid message index", "error", err, "vpnAddrs", hostinfo.vpnAddrs)
		m.deleteOutbound(hh)
		return
	}
	hostinfo.ConnectionState = cs

	remoteCert := result.RemoteCert
	if remoteCert == nil {
		f.l.Error("Handshake completed without peer certificate", "vpnAddrs", hostinfo.vpnAddrs, "from", via)
		m.deleteOutbound(hh)
		return
	}

	hostinfo.remoteIndexId = result.RemoteIndex
	hostinfo.lastHandshakeTime = result.HandshakeTime

	if !via.IsRelayed {
		hostinfo.SetRemote(via.UdpAddr)
	} else {
		hostinfo.relayState.InsertRelayTo(via.relayHI.vpnAddrs[0])
	}

	hsField := mLogFields(uint64(machine.MessageIndex()), machine.Subtype())
	vpnAddrs, anyVpnAddrsInCommon, ok := hm.extractPeerVpnAddrs(via, remoteCert, "handshake", hsField)
	if !ok || !slices.Contains(vpnAddrs, hostinfo.vpnAddrs[0]) {
		m.deleteOutbound(hh)
		return
	}

	hostinfo.vpnAddrs = vpnAddrs
	hostinfo.buildNetworks(f.myVpnNetworksTable, remoteCert.Certificate)

	m.completeOutbound(hh, f)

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

	hm.flushPacketStore(hostinfo, hh.packetStore)

	hostinfo.remotes.RefreshFromHandshake(vpnAddrs)
	f.metricHandshakes.Update(duration)

	if f.lightHouse.IsAnyLighthouseAddr(vpnAddrs) {
		f.lightHouse.TriggerUpdate()
	}
}

// Inbound responder flow

func (m *hybridHandshakeManager) handleMsg1(via ViaSender, packet []byte, _ *header.H, in inboundInfo) {
	hm := m.hm
	f := hm.f
	cs := f.pki.getCertState()

	v := cs.DefaultVersion()
	if cs.GetCredential(v) == nil {
		f.l.Error("Unable to handshake with host because no certificate is available",
			"from", via, "certVersion", v)
		return
	}

	machine, err := handshake.NewMachine(
		v, cs.GetCredential,
		hm.certVerifier(), func() (uint32, error) { return generateIndex(f.l) },
		false, header.HandshakeIX1MLKEM,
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
	if result != nil {
		// IX1+MLKEM never completes on msg1.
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

	rawMsg1 := packet[header.Len:]
	initiatorIdx := machine.RemoteIndex()

	// Fast-path: answer repeats of msg1 while pending, or drop late msg1s whose tunnel already completed.
	if pending, completed := m.checkMsg1AlreadySeen(vpnAddrs[0], initiatorIdx, rawMsg1); pending != nil || completed {
		if pending != nil {
			m.resendPendingMsg2(via, pending, in)
		}
		return
	}

	// A reassembled msg1 is owned exclusively; an unfragmented one aliases the listener's buffer.
	msg1 := rawMsg1
	if !in.fragmented {
		msg1 = bytes.Clone(msg1)
	}

	pr := &hybridResponder{
		startTime:      time.Now(),
		localIndex:     machine.LocalIndex(),
		remoteIndex:    initiatorIdx,
		handshakeTime:  machine.HandshakeTime(),
		vpnAddrs:       vpnAddrs,
		machine:        machine,
		msg1:           msg1,
		msg2:           response,
		initialRemote:  via.UdpAddr,
		initialRelayed: via.IsRelayed,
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
		"initiatorIndex", pr.remoteIndex,
		"responderIndex", pr.localIndex,
		"handshake", mLogFields(uint64(machine.MessageIndex()), machine.Subtype()),
	)

	existingPending, existingTunnel, err := m.registerPendingResponder(pr)
	if err != nil {
		switch {
		case errors.Is(err, ErrAlreadySeen):
			if existingPending != nil {
				m.resendPendingMsg2(via, existingPending, in)
			}
		case errors.Is(err, ErrExistingHostInfo):
			f.l.Debug("Ignoring stale handshake msg1, existing tunnel is newer or equal",
				"vpnAddrs", pr.vpnAddrs,
				"from", via,
				"existingTime", existingTunnel.lastHandshakeTime,
				"incomingTime", pr.handshakeTime,
			)
		default:
			f.l.Error("Failed to register pending responder due to localIndex collision",
				"vpnAddrs", pr.vpnAddrs,
				"from", via,
				"localIndex", pr.localIndex,
				"initiatorIndex", pr.remoteIndex,
				"responderIndex", pr.localIndex,
			)
		}
		return
	}

	m.sendPendingMsg2(via, pr, false, in)
}

// handleMsg3 processes msg3 for a pending hybrid responder, completes the
// tunnel into mainHostMap, and sends the unfragmented msg4 confirmation.
func (m *hybridHandshakeManager) handleMsg3(via ViaSender, pr *hybridResponder, packet []byte, fragmented bool) {
	hm := m.hm
	f := hm.f

	pr.Lock()
	defer pr.Unlock()
	if m.queryResponderByIndex(pr.localIndex) != pr {
		return
	}

	if !hm.allowRemote(via, pr.vpnAddrs) {
		return
	}

	response, result, err := pr.machine.ProcessPacket(nil, packet)
	if err != nil {
		if pr.machine.Failed() {
			hm.l.Warn("Failed to process handshake packet, abandoning",
				"vpnAddrs", pr.vpnAddrs, "from", via, "error", err)
			m.deletePendingResponder(pr)
		} else {
			hm.l.Debug("Failed to process handshake packet",
				"vpnAddrs", pr.vpnAddrs, "from", via, "error", err)
		}
		return
	}
	if result == nil {
		return
	}

	connState, err := newConnectionStateFromResult(result)
	if err != nil {
		f.l.Error("Discarding handshake with an invalid message index", "error", err, "vpnAddrs", pr.vpnAddrs)
		m.deletePendingResponder(pr)
		return
	}

	hostinfo := &HostInfo{
		localIndexId:      result.LocalIndex,
		remoteIndexId:     result.RemoteIndex,
		lastHandshakeTime: result.HandshakeTime,
		vpnAddrs:          pr.vpnAddrs,
		ConnectionState:   connState,
		remotes:           hm.lightHouse.QueryCache(pr.vpnAddrs),
		relayState: RelayState{
			relays:         nil,
			relayForByAddr: map[netip.Addr]*Relay{},
			relayForByIdx:  map[uint32]*Relay{},
		},
	}
	hostinfo.buildNetworks(f.myVpnNetworksTable, result.RemoteCert.Certificate)

	// Cache (msg3, msg4) before publishing to mainHostMap so repeat msg3s can draw msg4 immediately.
	if response != nil {
		req := packet[header.Len:]
		if !fragmented {
			req = bytes.Clone(req)
		}
		hostinfo.setHandshakeExchange(req, response)
	}

	// The initiator sent msg3 on the path msg2 got through, so use that path.
	if !via.IsRelayed {
		addr := via.UdpAddr
		hostinfo.remote.Store(&addr)
	} else {
		hostinfo.relayState.InsertRelayTo(via.relayHI.vpnAddrs[0])
	}

	existing, err := m.completeResponder(pr, hostinfo, f)
	if err != nil {
		hm.logCheckAndCompleteError(err, existing, hostinfo, via, header.HandshakeIX1MLKEM, result.MessageIndex)
		return
	}

	if !via.IsRelayed {
		hostinfo.remotes.LearnRemote(hostinfo.vpnAddrs[0], via.UdpAddr)
	}
	hostinfo.remotes.RefreshFromHandshake(hostinfo.vpnAddrs)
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
		"handshake", mLogFields(uint64(pr.machine.MessageIndex()), pr.machine.Subtype()),
		"durationNs", time.Since(pr.startTime).Nanoseconds(),
	)

	// Send msg4 as a single unfragmented packet. If it is lost, the initiator's
	// msg3 retry draws the cached copy via answerRepeatMsg3.
	if response != nil {
		m.sendConfirm(via, response, hostinfo, false)
	}
}

func (m *hybridHandshakeManager) sendPendingMsg2(via ViaSender, pr *hybridResponder, cached bool, in inboundInfo) {
	if pr.msg2 == nil {
		return
	}
	hm := m.hm
	f := hm.f

	logFields := []any{
		"vpnAddrs", pr.vpnAddrs,
		"handshake", mLogFields(2, header.HandshakeIX1MLKEM),
		"cached", cached,
		"initiatorIndex", pr.remoteIndex,
		"responderIndex", pr.localIndex,
	}

	send, err := hm.sendTo(via)
	if err != nil {
		f.l.Error("Failed to send handshake message", append(logFields, "error", err)...)
		return
	}
	if via.IsRelayed {
		logFields = append(logFields, "relay", via.relayHI.vpnAddrs[0])
		via.relayHI.relayState.UpdateRelayForByIdxState(via.relay.LocalIndex, Established)
	} else {
		logFields = append(logFields, "from", via)
	}

	cookieSent, err := m.transmitResponse(hm, via, pr.msg2, pr.localIndex, pr.remoteIndex, &pr.nextSymbol, send, in, m.responderRepairWanted(pr))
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

func (m *hybridHandshakeManager) resendPendingMsg2(via ViaSender, pr *hybridResponder, in inboundInfo) {
	if !m.hm.allowRemote(via, pr.vpnAddrs) {
		return
	}
	m.sendPendingMsg2(via, pr, true, in)
}

// sendConfirm sends msg4 as a single unfragmented packet. Confirmation messages
// are a fixed 32 bytes, so they are never fragmented even under fragment: always.
func (m *hybridHandshakeManager) sendConfirm(via ViaSender, msg []byte, hostinfo *HostInfo, cached bool) {
	if msg == nil {
		return
	}
	hm := m.hm
	f := hm.f

	logFields := []any{
		"vpnAddrs", hostinfo.vpnAddrs,
		"handshake", mLogFields(4, header.HandshakeIX1MLKEM),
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

	send, err := hm.sendTo(via)
	if err != nil {
		f.l.Error("Failed to send handshake message", append(logFields, "error", err)...)
		return
	}
	if via.IsRelayed {
		logFields = append(logFields, "relay", via.relayHI.vpnAddrs[0])
		hostinfo.relayState.InsertRelayTo(via.relayHI.vpnAddrs[0])
		via.relayHI.relayState.UpdateRelayForByIdxState(via.relay.LocalIndex, Established)
	} else {
		logFields = append(logFields, "from", via)
	}

	countSent(hm, [][]byte{msg})
	if err := send(msg); err != nil {
		f.l.Error("Failed to send handshake message", append(logFields, "error", err)...)
		return
	}
	f.l.Info("Handshake message sent", logFields...)
}

func (m *hybridHandshakeManager) answerRepeatMsg3(via ViaSender, existing *HostInfo, msg4 []byte) {
	if msg4 == nil {
		return
	}
	if existing.ConnectionState != nil && existing.ConnectionState.heardFromPeer(4) {
		return
	}
	if !m.hm.allowRemote(via, existing.vpnAddrs) {
		return
	}
	m.sendConfirm(via, msg4, existing, true)
}

func (m *hybridHandshakeManager) checkMsg1AlreadySeen(addr netip.Addr, initiatorIdx uint32, msg1 []byte) (pending *hybridResponder, completed bool) {
	m.hm.mainHostMap.RLock()
	for _, hostinfo := range m.hm.mainHostMap.unlockedGetHostList(addr) {
		if hostinfo.remoteIndexId == initiatorIdx {
			if ex := hostinfo.handshakeExchange.Load(); ex != nil && ex.subtype() == header.HandshakeIX1MLKEM {
				m.hm.mainHostMap.RUnlock()
				return nil, true
			}
		}
	}
	m.hm.mainHostMap.RUnlock()

	m.RLock()
	defer m.RUnlock()
	for _, pr := range m.respondersByInitiator[initiatorIdx] {
		if bytes.Equal(pr.msg1, msg1) {
			return pr, false
		}
	}
	return nil, false
}

// Fragmentation & cookie handling for Hybrid

func (m *hybridHandshakeManager) reassemble(via ViaSender, packet []byte, h *header.H) (msg []byte, in inboundInfo, ok bool) {
	if h.MessageCounter == fragCookieCounter {
		m.handleCookie(via, packet, h)
		return nil, in, false
	}

	fh, sym, err := fragment.Parse(packet[header.Len:])
	if err != nil {
		m.hm.l.Debug("dropping malformed handshake fragment", "from", via, "error", err)
		return nil, in, false
	}

	switch h.MessageCounter {
	case 1:
		now := time.Now()
		key, src := fragKeyFor(via, fh.FragID)
		if m.answerRepeatMsg1Frag(via, fh, sym, len(packet), now) {
			return nil, in, false
		}
		// Drop late msg1 fragments for a tunnel that already progressed past msg2
		// before reassembling or paying ML-DSA / ML-KEM crypto.
		if hi := m.hm.mainHostMap.QueryReverseIndex(fh.FragID); hi != nil {
			if ex := hi.handshakeExchange.Load(); ex != nil && ex.subtype() == header.HandshakeIX1MLKEM {
				return nil, in, false
			}
		}
		validated := via.IsRelayed || (fh.HasCookie() && m.cookies.valid(key, fh.Cookie, now))
		if validated && !via.IsRelayed {
			src = fragSource{addr: via.UdpAddr}
		}
		if m.fragTable.Load() >= fragCookieLoad && !validated {
			m.sendCookie(m.hm, via, h.Subtype, fh.FragID, key, len(packet), now)
			return nil, in, false
		}
		res, err := m.fragTable.Add(key, src, now, fh, sym)
		if errors.Is(err, fragment.ErrSourceQuota) && !validated {
			m.sendCookie(m.hm, via, h.Subtype, fh.FragID, key, len(packet), now)
			return nil, in, false
		}
		if err != nil {
			m.hm.l.Debug("dropping handshake fragment", "from", via, "error", err)
			return nil, in, false
		}
		if res == nil {
			return nil, in, false
		}
		in = inboundInfo{fragmented: true, validated: validated, received: res.Received}
		return reassembled(h, res.Packet), in, true

	default:
		if pr := m.queryResponderByIndex(h.RemoteIndex); pr != nil {
			msg, ok = m.collectRespFragment(via, pr, h, fh, sym)
			return msg, inboundInfo{fragmented: true}, ok
		}
		if hh := m.queryOutboundByIndex(h.RemoteIndex); hh != nil {
			msg, ok = m.collectInitFragment(via, hh, h, fh, sym)
			return msg, inboundInfo{fragmented: true}, ok
		}
		if h.MessageCounter == 3 {
			m.answerRepeatMsg3Frag(via, h, fh, sym, len(packet), time.Now())
		}
		return nil, in, false
	}
}

func (m *hybridHandshakeManager) answerRepeatMsg1Frag(via ViaSender, fh fragment.Header, sym []byte, received int, now time.Time) bool {
	var matched *hybridResponder
	m.RLock()
	for _, pr := range m.respondersByInitiator[fh.FragID] {
		if fragment.Matches(pr.msg1, fh, sym) {
			matched = pr
			break
		}
	}
	m.RUnlock()
	if matched == nil {
		return false
	}

	l, err := fh.Layout()
	if err != nil {
		return false
	}
	key, _ := fragKeyFor(via, fh.FragID)
	got, answer := m.fragTable.Repeat(key, now, received, l.K)
	if !answer {
		return true
	}
	validated := via.IsRelayed || (fh.HasCookie() && m.cookies.valid(key, fh.Cookie, now))
	m.resendPendingMsg2(via, matched, inboundInfo{fragmented: true, validated: validated, received: got})
	return true
}

func (m *hybridHandshakeManager) answerRepeatMsg3Frag(via ViaSender, h *header.H, fh fragment.Header, sym []byte, received int, now time.Time) {
	hostinfo := m.hm.mainHostMap.QueryIndex(h.RemoteIndex)
	if hostinfo == nil || hostinfo.remoteIndexId != fh.FragID {
		return
	}
	ex := hostinfo.handshakeExchange.Load()
	if ex == nil || ex.subtype() != header.HandshakeIX1MLKEM || !fragment.Matches(ex.req, fh, sym) {
		return
	}
	l, err := fh.Layout()
	if err != nil {
		return
	}
	key, _ := fragKeyFor(via, fh.FragID)
	key.stage = 3
	_, answer := m.fragTable.Repeat(key, now, received, l.K)
	if !answer {
		return
	}
	m.answerRepeatMsg3(via, hostinfo, ex.resp)
}

func (m *hybridHandshakeManager) collectInitFragment(via ViaSender, hh *hybridOutbound, h *header.H, fh fragment.Header, sym []byte) ([]byte, bool) {
	hh.Lock()
	defer hh.Unlock()
	if m.queryOutboundByIndex(hh.hostinfo.localIndexId) != hh || hh.machine == nil {
		return nil, false
	}
	assembler := hh.slotFor(fh)
	if assembler == nil {
		return nil, false
	}
	ready, err := assembler.Add(fh, sym)
	if err != nil || !ready {
		return nil, false
	}
	pkt, err := assembler.Decode(make([]byte, header.Len))
	hh.dropSlot(assembler)
	if err != nil {
		m.hm.l.Debug("failed to decode handshake fragments", "from", via, "error", err)
		return nil, false
	}
	return reassembled(h, pkt), true
}

func (m *hybridHandshakeManager) collectRespFragment(via ViaSender, pr *hybridResponder, h *header.H, fh fragment.Header, sym []byte) ([]byte, bool) {
	pr.Lock()
	defer pr.Unlock()
	if m.queryResponderByIndex(pr.localIndex) != pr || fh.FragID != pr.remoteIndex {
		return nil, false
	}
	assembler := pr.msg3Assembly(fh)
	if assembler == nil {
		return nil, false
	}
	ready, err := assembler.Add(fh, sym)
	if err != nil || !ready {
		return nil, false
	}
	pkt, err := assembler.Decode(make([]byte, header.Len))
	pr.fragSlot = fragSlot{}
	if err != nil {
		m.hm.l.Debug("failed to decode handshake fragments", "from", via, "error", err)
		return nil, false
	}
	return reassembled(h, pkt), true
}

func (m *hybridHandshakeManager) handleCookie(via ViaSender, packet []byte, h *header.H) {
	if len(packet) != fragCookieReplyLen {
		return
	}
	hh := m.queryOutboundByIndex(h.RemoteIndex)
	if hh == nil {
		return
	}
	hh.Lock()
	defer hh.Unlock()
	// Cookies only apply while broadcasting msg1.
	if m.queryOutboundByIndex(hh.hostinfo.localIndexId) != hh || hh.outbound == nil || hh.awaitingMsg4() {
		return
	}
	if hh.outbound.sender == nil {
		if err := hh.outbound.useFragments(hh.hostinfo.localIndexId); err != nil {
			m.hm.l.Debug("Failed to fragment handshake for a cookie", "to", via, "error", err)
			return
		}
	}
	var c fragment.Cookie
	copy(c[:], packet[header.Len:])
	hh.outbound.sender.SetCookie(c)

	if !via.IsRelayed && !slices.Contains(hh.lastRemotes, via.UdpAddr) {
		return
	}
	now := time.Now()
	if now.Sub(hh.cookieResendAt) < m.hm.config.tryInterval {
		return
	}
	hh.cookieResendAt = now
	pkts, later, err := hh.outbound.packets()
	if err != nil {
		return
	}
	send, err := m.hm.sendTo(via)
	if err != nil {
		m.hm.l.Debug("Failed to resend handshake with cookie", "to", via, "error", err)
		return
	}
	if err := m.sendFragmented(m.hm, pkts, later, send, m.outboundRepairWanted(hh, hh.outbound)); err != nil {
		m.hm.l.Debug("Failed to resend handshake with cookie", "to", via, "error", err)
	}
}

// Index, responder, and map management

func (m *hybridHandshakeManager) allocateOutboundIndex(hh *hybridOutbound) (uint32, error) {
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
		m.outboundByIndex[index] = hh
		return index, nil
	}
	return 0, errors.New("failed to generate unique localIndexId")
}

func (m *hybridHandshakeManager) registerPendingResponder(pr *hybridResponder) (*hybridResponder, *HostInfo, error) {
	hm := m.hm
	hm.mainHostMap.RLock()
	defer hm.mainHostMap.RUnlock()
	m.Lock()
	defer m.Unlock()

	if existingHostInfo, found := hm.mainHostMap.Hosts[pr.vpnAddrs[0]]; found && existingHostInfo != nil {
		for _, existing := range hm.mainHostMap.unlockedGetHostList(pr.vpnAddrs[0]) {
			if existing.remoteIndexId == pr.remoteIndex {
				if ex := existing.handshakeExchange.Load(); ex != nil && ex.subtype() == header.HandshakeIX1MLKEM {
					return nil, existing, ErrAlreadySeen
				}
			}
		}
		if existingHostInfo.lastHandshakeTime >= pr.handshakeTime && !existingHostInfo.ConnectionState.initiator {
			return nil, existingHostInfo, ErrExistingHostInfo
		}
	}

	for _, pending := range m.respondersByInitiator[pr.remoteIndex] {
		if bytes.Equal(pending.msg1, pr.msg1) {
			return pending, nil, ErrAlreadySeen
		}
	}

	if existing, found := hm.mainHostMap.Indexes[pr.localIndex]; found {
		return nil, existing, ErrLocalIndexCollision
	}
	if _, loaded := hm.pendingIndexes.LoadOrStore(pr.localIndex, pr); loaded {
		return nil, nil, ErrLocalIndexCollision
	}

	m.respondersByIndex[pr.localIndex] = pr
	m.respondersByInitiator[pr.remoteIndex] = append(m.respondersByInitiator[pr.remoteIndex], pr)
	return nil, nil, nil
}

// completeResponder atomically promotes a pending hybrid responder to mainHostMap
// and removes its pending responder entry in a single critical section.
func (m *hybridHandshakeManager) completeResponder(pr *hybridResponder, hostinfo *HostInfo, f *Interface) (*HostInfo, error) {
	hm := m.hm
	hm.mainHostMap.Lock()
	defer hm.mainHostMap.Unlock()
	m.Lock()
	defer m.Unlock()

	existing, err := hm.unlockedCheckAndComplete(hostinfo, f, pr)
	m.unlockedDeletePendingResponder(pr)
	return existing, err
}

func (m *hybridHandshakeManager) completeOutbound(hh *hybridOutbound, f *Interface) {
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

	m.unlockedDeleteOutbound(hh)
	hm.mainHostMap.unlockedAddHostInfo(hostinfo, f)
	hm.ecmpGateways.markUp(hostinfo.vpnAddrs...)
}

func (m *hybridHandshakeManager) deleteOutbound(hh *hybridOutbound) {
	m.Lock()
	m.unlockedDeleteOutbound(hh)
	m.Unlock()
}

func (m *hybridHandshakeManager) unlockedDeleteOutbound(hh *hybridOutbound) {
	hostinfo := hh.hostinfo
	for _, addr := range hostinfo.vpnAddrs {
		if cur, ok := m.outboundByVpn[addr]; ok && cur == hh {
			delete(m.outboundByVpn, addr)
		}
	}
	if len(m.outboundByVpn) == 0 {
		m.outboundByVpn = map[netip.Addr]*hybridOutbound{}
	}
	if cur, ok := m.outboundByIndex[hostinfo.localIndexId]; ok && cur == hh {
		delete(m.outboundByIndex, hostinfo.localIndexId)
		m.hm.pendingIndexes.CompareAndDelete(hostinfo.localIndexId, hh)
	}
	if len(m.outboundByIndex) == 0 {
		m.outboundByIndex = map[uint32]*hybridOutbound{}
	}
	if m.hm.l.Enabled(context.Background(), slog.LevelDebug) {
		m.hm.l.Debug("Pending hostmap hostInfo deleted",
			"hostMap", map[string]any{"mapTotalSize": len(m.outboundByVpn),
				"vpnAddrs": hostinfo.vpnAddrs, "indexNumber": hostinfo.localIndexId, "remoteIndexNumber": hostinfo.remoteIndexId},
		)
	}
}

func (m *hybridHandshakeManager) deletePendingResponder(pr *hybridResponder) {
	m.Lock()
	defer m.Unlock()
	m.unlockedDeletePendingResponder(pr)
}

// unlockedDeletePendingResponder removes pr from the responder maps and
// pendingIndexes. Callers must hold m.Lock().
func (m *hybridHandshakeManager) unlockedDeletePendingResponder(pr *hybridResponder) {
	if cur, ok := m.respondersByIndex[pr.localIndex]; ok && cur == pr {
		delete(m.respondersByIndex, pr.localIndex)
		m.hm.pendingIndexes.CompareAndDelete(pr.localIndex, pr)
	}
	if len(m.respondersByIndex) == 0 {
		m.respondersByIndex = map[uint32]*hybridResponder{}
	}

	if list := m.respondersByInitiator[pr.remoteIndex]; len(list) > 0 {
		filtered := list[:0]
		for _, item := range list {
			if item != pr {
				filtered = append(filtered, item)
			}
		}
		if len(filtered) == 0 {
			delete(m.respondersByInitiator, pr.remoteIndex)
		} else {
			m.respondersByInitiator[pr.remoteIndex] = filtered
		}
	}
	if len(m.respondersByInitiator) == 0 {
		m.respondersByInitiator = map[uint32][]*hybridResponder{}
	}
}

func (m *hybridHandshakeManager) deleteHostInfo(hostinfo *HostInfo) {
	m.Lock()
	defer m.Unlock()
	for _, addr := range hostinfo.vpnAddrs {
		if cur, ok := m.outboundByVpn[addr]; ok && cur.hostinfo == hostinfo {
			delete(m.outboundByVpn, addr)
		}
	}
	if len(m.outboundByVpn) == 0 {
		m.outboundByVpn = map[netip.Addr]*hybridOutbound{}
	}
	if cur, ok := m.outboundByIndex[hostinfo.localIndexId]; ok && cur.hostinfo == hostinfo {
		delete(m.outboundByIndex, hostinfo.localIndexId)
		m.hm.pendingIndexes.CompareAndDelete(hostinfo.localIndexId, cur)
	}
	if len(m.outboundByIndex) == 0 {
		m.outboundByIndex = map[uint32]*hybridOutbound{}
	}
}

// expirePendingResponders drops pending responders that never received msg3.
func (m *hybridHandshakeManager) expirePendingResponders(now time.Time) {
	m.Lock()
	defer m.Unlock()
	if len(m.respondersByIndex) == 0 {
		return
	}
	timeout := hsTimeout(m.hm.config.retries, m.hm.config.tryInterval)
	for _, pr := range m.respondersByIndex {
		if now.After(pr.startTime.Add(timeout)) {
			m.unlockedDeletePendingResponder(pr)
		}
	}
}

func (m *hybridHandshakeManager) copyPending(vpnAddr netip.Addr) *ControlHostInfo {
	hh := m.queryOutboundByVpn(vpnAddr)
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

func (m *hybridHandshakeManager) queryVpnAddr(vpnIp netip.Addr) *HostInfo {
	if hh := m.queryOutboundByVpn(vpnIp); hh != nil {
		return hh.hostinfo
	}
	return nil
}

func (m *hybridHandshakeManager) queryVpnIp(vpnIp netip.Addr) *HandshakeHostInfo {
	if hh := m.queryOutboundByVpn(vpnIp); hh != nil {
		return &hh.HandshakeHostInfo
	}
	return nil
}

func (m *hybridHandshakeManager) queryOutboundByVpn(vpnIp netip.Addr) *hybridOutbound {
	m.RLock()
	defer m.RUnlock()
	return m.outboundByVpn[vpnIp]
}

func (m *hybridHandshakeManager) queryOutboundByIndex(index uint32) *hybridOutbound {
	m.RLock()
	defer m.RUnlock()
	return m.outboundByIndex[index]
}

func (m *hybridHandshakeManager) queryResponderByIndex(index uint32) *hybridResponder {
	m.RLock()
	defer m.RUnlock()
	return m.respondersByIndex[index]
}

func (m *hybridHandshakeManager) queryIndexHostInfo(index uint32) *HostInfo {
	m.RLock()
	defer m.RUnlock()
	if hh := m.outboundByIndex[index]; hh != nil {
		return hh.hostinfo
	}
	if pr := m.respondersByIndex[index]; pr != nil {
		return pr.snapshotHostInfo()
	}
	return nil
}

func (m *hybridHandshakeManager) forEachVpnAddr(f controlEach) {
	m.RLock()
	defer m.RUnlock()
	for _, v := range m.outboundByVpn {
		f(v.hostinfo)
	}
}

func (m *hybridHandshakeManager) forEachIndex(f controlEach) {
	m.RLock()
	defer m.RUnlock()
	for _, v := range m.outboundByIndex {
		f(v.hostinfo)
	}
	for _, pr := range m.respondersByIndex {
		f(pr.snapshotHostInfo())
	}
}

func (m *hybridHandshakeManager) pendingHostsLen() int {
	m.RLock()
	defer m.RUnlock()
	return len(m.outboundByVpn)
}

func (m *hybridHandshakeManager) pendingIndexesLen() int {
	m.RLock()
	defer m.RUnlock()
	return len(m.outboundByIndex) + len(m.respondersByIndex)
}
