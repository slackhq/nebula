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
	"github.com/slackhq/nebula/handshake/fragment"
	"github.com/slackhq/nebula/header"
)

// ixHandshakeManager handles classical 2-message Noise IX handshakes
// (HandshakeIXPSK0 / HandshakeIXPSK0Fragmented).
//
// Outbound initiators are tracked in vpnIps and indexes (1:1 once msg1 is built).
// Responders are stateless in this manager: a valid msg1 completes directly into mainHostMap
// and caches (msg1, msg2) on the resulting HostInfo for repeat detection.
type ixHandshakeManager struct {
	hm *HandshakeManager

	// Mutex for interacting with vpnIps and indexes.
	// Lock order: hh.Lock -> mainHostMap -> ix.Lock -> lightHouse -> RemoteList.
	sync.RWMutex
	vpnIps   map[netip.Addr]*HandshakeHostInfo
	indexes  map[uint32]*HandshakeHostInfo
	attempts uint64

	OutboundHandshakeTimer *LockingTimerWheel[outboundRetry]

	fragTransport
}

func newIXHandshakeManager(hm *HandshakeManager) *ixHandshakeManager {
	m := &ixHandshakeManager{
		hm:                     hm,
		vpnIps:                 map[netip.Addr]*HandshakeHostInfo{},
		indexes:                map[uint32]*HandshakeHostInfo{},
		OutboundHandshakeTimer: NewLockingTimerWheel[outboundRetry](hm.config.tryInterval, hsTimeout(hm.config.retries, hm.config.tryInterval)),
	}
	m.initFragmentTransport(hm.config.fragment)
	return m
}

func (m *ixHandshakeManager) tick(now time.Time) {
	m.nextOutboundTimerTick(now)
	m.tickFragmentTransport(now)
}

func (m *ixHandshakeManager) nextOutboundTimerTick(now time.Time) {
	m.OutboundHandshakeTimer.Advance(now)
	for {
		r, has := m.OutboundHandshakeTimer.Purge()
		if !has {
			break
		}
		m.handleOutbound(r, false)
	}
}

func (m *ixHandshakeManager) handleIncoming(via ViaSender, packet []byte, h *header.H) {
	if h.Subtype == header.HandshakeIXPSK0Fragmented {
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

func (m *ixHandshakeManager) handleMessage(via ViaSender, packet []byte, h *header.H, in inboundInfo) {
	switch h.MessageCounter {
	case 1:
		m.handleMsg1(via, packet, h, in)
	case 2:
		if hh := m.queryIndex(h.RemoteIndex); hh != nil {
			m.handleMsg2(via, hh, packet)
		}
	}
}

func (m *ixHandshakeManager) startHandshake(vpnAddr netip.Addr, cacheCb func(*HandshakeHostInfo)) *HostInfo {
	hm := m.hm
	m.Lock()

	if hh, ok := m.vpnIps[vpnAddr]; ok {
		if cacheCb != nil {
			cacheCb(hh)
		}
		m.Unlock()
		return hh.hostinfo
	}

	hh := m.unlockedNewOutbound(vpnAddr, hm.lightHouse.QueryCache([]netip.Addr{vpnAddr}), time.Now(), 0)
	hm.metricInitiated.Inc(1)

	if cacheCb != nil {
		cacheCb(hh)
	}

	// If this is a static host, we don't need to wait for the HostQueryReply
	// We can trigger the handshake right now.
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
	// If this host came from a static_map hostname its addresses may have moved, retries will pick up anything new.
	hh.hostinfo.remotes.ResolveHostnames()
	return hh.hostinfo
}

// unlockedNewOutbound creates and registers a new pending IX initiator handshake for vpnAddr.
// Callers must hold m.Lock() and ensure m.vpnIps[vpnAddr] is absent.
func (m *ixHandshakeManager) unlockedNewOutbound(vpnAddr netip.Addr, remotes *RemoteList, startTime time.Time, counter int64) *HandshakeHostInfo {
	m.attempts++
	hh := &HandshakeHostInfo{
		hostinfo:  newOutboundHostInfo(vpnAddr, remotes),
		startTime: startTime,
		attempt:   m.attempts,
		counter:   counter,
	}
	m.vpnIps[vpnAddr] = hh
	m.OutboundHandshakeTimer.Add(outboundRetry{vpnAddr: vpnAddr, attempt: hh.attempt}, m.hm.config.tryInterval*time.Duration(max(counter, 1)))
	return hh
}

// restartHandshake atomically replaces hh with a fresh initiator attempt carrying its
// retry budget and queued packets, or times it out once retries are exhausted.
// Callers must hold hh.Lock().
func (m *ixHandshakeManager) restartHandshake(hh *HandshakeHostInfo) {
	vpnAddr := hh.hostinfo.vpnAddrs[0]
	if hh.counter >= m.hm.config.retries {
		m.timeoutHandshake(hh, vpnAddr)
		return
	}

	m.Lock()
	if m.vpnIps[vpnAddr] != hh {
		m.Unlock()
		return
	}
	remotes := hh.hostinfo.remotes
	m.unlockedDelete(hh)
	newHH := m.unlockedNewOutbound(vpnAddr, remotes, hh.startTime, hh.counter)
	newHH.initiatingVersionOverride = hh.initiatingVersionOverride
	newHH.packetStore = hh.packetStore
	hh.packetStore = nil
	m.Unlock()

	m.hm.lightHouse.QueryServer(vpnAddr)
	remotes.ResolveHostnames()
}

func (m *ixHandshakeManager) handshakeForRetry(retryAttempt outboundRetry, lighthouseTriggered bool) *HandshakeHostInfo {
	m.RLock()
	defer m.RUnlock()
	hh := m.vpnIps[retryAttempt.vpnAddr]
	if hh == nil || (!lighthouseTriggered && hh.attempt != retryAttempt.attempt) {
		return nil
	}
	return hh
}

func (m *ixHandshakeManager) handleOutbound(retryAttempt outboundRetry, lighthouseTriggered bool) {
	hh := m.handshakeForRetry(retryAttempt, lighthouseTriggered)
	if hh == nil {
		return
	}
	hh.Lock()
	defer hh.Unlock()

	if m.queryVpnIp(retryAttempt.vpnAddr) != hh {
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
				// Failed after attaching the Machine; abandon immediately rather than
				// spinning empty retries until timeout.
				m.deleteOutbound(hh)
				return
			}
			m.OutboundHandshakeTimer.Add(retryAttempt, m.hm.config.tryInterval*time.Duration(hh.counter))
			return
		}
	}

	m.retryBroadcast(hh, retryAttempt, lighthouseTriggered)
}

func (m *ixHandshakeManager) timeoutHandshake(hh *HandshakeHostInfo, vpnIp netip.Addr) {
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

func (m *ixHandshakeManager) buildMsg1(hh *HandshakeHostInfo) bool {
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
		true, header.HandshakeIXPSK0,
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

func (m *ixHandshakeManager) retryBroadcast(hh *HandshakeHostInfo, retryAttempt outboundRetry, lighthouseTriggered bool) {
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

	// Re-query the lighthouse once at attempt 5 if we only know <= 1 remote,
	// in case our initial query raced with the peer registering.
	if len(remotes) <= 1 && hh.counter == 5 {
		hm.lightHouse.QueryServer(vpnIp)
	}

	now, later, err := hh.outbound.packets()
	if err != nil {
		hostinfo.logger(hm.l).Error("Failed to fragment handshake", "error", err)
		m.OutboundHandshakeTimer.Add(retryAttempt, hm.config.tryInterval*time.Duration(hh.counter))
		return
	}

	wanted := m.outboundRepairWanted(hh)
	var sentTo []netip.AddrPort
	hostinfo.remotes.ForEach(hm.mainHostMap.GetPreferredRanges(), func(addr netip.AddrPort, _ bool) {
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

	// A lighthouse trigger doesn't remove the existing timer entry, so don't double-add.
	if !lighthouseTriggered {
		m.OutboundHandshakeTimer.Add(retryAttempt, hm.config.tryInterval*time.Duration(hh.counter))
	}
}

func (m *ixHandshakeManager) outboundRepairWanted(hh *HandshakeHostInfo) func() bool {
	idx := hh.hostinfo.localIndexId
	return func() bool {
		return m.queryIndex(idx) == hh
	}
}

func (m *ixHandshakeManager) responderRepairWanted(hostinfo *HostInfo) func() bool {
	return func() bool {
		return m.hm.mainHostMap.QueryIndex(hostinfo.localIndexId) == hostinfo
	}
}

func (m *ixHandshakeManager) relayEstablished(target, relayAddr netip.Addr, send func([]byte) error) {
	hh := m.queryVpnIp(target)
	if hh == nil {
		return
	}
	hh.Lock()
	defer hh.Unlock()
	if m.queryVpnIp(target) != hh || hh.outbound == nil {
		return
	}
	now, later, err := hh.outbound.packets()
	if err != nil {
		return
	}
	hh.hostinfo.logger(m.hm.l).Info("Send handshake via new relay", "relay", relayAddr)
	if err := m.sendFragmented(m.hm, now, later, send, m.outboundRepairWanted(hh)); err != nil {
		hh.hostinfo.logger(m.hm.l).Debug("Failed to send handshake via new relay", "relay", relayAddr, "error", err)
	}
}

// handleMsg1 processes an incoming IX stage-1 packet, completes the responder
// tunnel directly into mainHostMap, and sends msg2.
func (m *ixHandshakeManager) handleMsg1(via ViaSender, packet []byte, _ *header.H, in inboundInfo) {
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
		false, header.HandshakeIXPSK0,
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
	if result == nil {
		return
	}

	remoteCert := result.RemoteCert
	if remoteCert == nil {
		f.l.Error("Handshake did not produce a peer certificate", "from", via)
		return
	}

	vpnAddrs, anyVpnAddrsInCommon, ok := hm.validatePeerCert(via, remoteCert)
	if !ok {
		return
	}

	// Fast-path: answer repeats of msg1 with the original msg2 without allocating a HostInfo.
	rawMsg1 := packet[header.Len:]
	if existing, resp := m.alreadyAnswered(vpnAddrs[0], rawMsg1); existing != nil {
		m.answerAlreadySeen(via, existing, resp, in)
		return
	}

	// A reassembled msg1 is owned exclusively; an unfragmented one aliases the listener's buffer.
	msg1 := rawMsg1
	if !in.fragmented {
		msg1 = bytes.Clone(msg1)
	}

	connState, err := newConnectionStateFromResult(result)
	if err != nil {
		f.l.Error("Discarding handshake with an invalid message index", "error", err, "vpnAddrs", vpnAddrs)
		return
	}

	hostinfo := &HostInfo{
		localIndexId:      result.LocalIndex,
		remoteIndexId:     result.RemoteIndex,
		lastHandshakeTime: result.HandshakeTime,
		vpnAddrs:          vpnAddrs,
		ConnectionState:   connState,
		remotes:           hm.lightHouse.QueryCache(vpnAddrs),
		relayState: RelayState{
			relays:         nil,
			relayForByAddr: map[netip.Addr]*Relay{},
			relayForByIdx:  map[uint32]*Relay{},
		},
	}
	hostinfo.setHandshakeExchange(msg1, response)
	if !via.IsRelayed {
		addr := via.UdpAddr
		hostinfo.remote.Store(&addr)
	}
	hostinfo.buildNetworks(f.myVpnNetworksTable, remoteCert.Certificate)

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

	existing, err := hm.CheckAndComplete(hostinfo, f)
	if err != nil {
		if hm.logCheckAndCompleteError(err, existing, hostinfo, via, header.HandshakeIXPSK0, result.MessageIndex) {
			if ex := existing.handshakeExchange.Load(); ex != nil {
				m.answerAlreadySeen(via, existing, ex.resp, in)
			}
		}
		return
	}

	if !via.IsRelayed {
		hostinfo.remotes.LearnRemote(hostinfo.vpnAddrs[0], via.UdpAddr)
	}
	hostinfo.remotes.RefreshFromHandshake(hostinfo.vpnAddrs)
	if f.lightHouse.IsAnyLighthouseAddr(hostinfo.vpnAddrs) {
		f.lightHouse.TriggerUpdate()
	}

	m.sendMsg2(via, response, hostinfo, false, in)
}

// handleMsg2 processes an incoming IX stage-2 packet for a pending initiator.
// Noise IX msg2 proves possession of the responder's static key via `es`, so
// the peer certificate is authenticated when ProcessPacket succeeds.
func (m *ixHandshakeManager) handleMsg2(via ViaSender, hh *HandshakeHostInfo, packet []byte) {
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
		m.deleteOutbound(hh)
		return
	}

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
	if !ok {
		m.deleteOutbound(hh)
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
		hostinfo.remotes.BlockRemote(via)
		m.restartHandshake(hh)
		// sendCloseTunnel may take the hostmap lock, so run it outside restartHandshake's lock.
		hostinfo.vpnAddrs = vpnAddrs
		f.sendCloseTunnel(hostinfo)
		return
	}

	hostinfo.vpnAddrs = vpnAddrs
	hostinfo.buildNetworks(f.myVpnNetworksTable, remoteCert.Certificate)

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

	hm.flushPacketStore(hostinfo, hh.packetStore)

	hostinfo.remotes.RefreshFromHandshake(vpnAddrs)
	f.metricHandshakes.Update(duration)

	if f.lightHouse.IsAnyLighthouseAddr(vpnAddrs) {
		f.lightHouse.TriggerUpdate()
	}
}

func (m *ixHandshakeManager) sendMsg2(via ViaSender, msg []byte, hostinfo *HostInfo, cached bool, in inboundInfo) {
	if msg == nil {
		return
	}
	hm := m.hm
	f := hm.f

	logFields := []any{
		"vpnAddrs", hostinfo.vpnAddrs,
		"handshake", mLogFields(2, header.HandshakeIXPSK0),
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

	cookieSent, err := m.transmitResponse(hm, via, msg, hostinfo.localIndexId, hostinfo.remoteIndexId, &hostinfo.handshakeNextSymbol, send, in, m.responderRepairWanted(hostinfo))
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

func (m *ixHandshakeManager) answerAlreadySeen(via ViaSender, existing *HostInfo, msg2 []byte, in inboundInfo) {
	if msg2 == nil {
		return
	}
	if existing.ConnectionState.heardFromPeer(2) {
		return
	}
	if !m.hm.allowRemote(via, existing.vpnAddrs) {
		return
	}
	if existing.SetRemoteIfPreferred(m.hm.mainHostMap, via) {
		m.hm.f.SendMessageToVpnAddr(header.Test, header.TestRequest, existing.vpnAddrs[0], []byte(""), make([]byte, 12, 12), make([]byte, mtu))
	}
	m.sendMsg2(via, msg2, existing, true, in)
}

func (m *ixHandshakeManager) alreadyAnswered(addr netip.Addr, msg1 []byte) (*HostInfo, []byte) {
	m.hm.mainHostMap.RLock()
	defer m.hm.mainHostMap.RUnlock()
	for _, hostinfo := range m.hm.mainHostMap.unlockedGetHostList(addr) {
		if ex := hostinfo.handshakeExchange.Load(); ex != nil && ex.subtype() == header.HandshakeIXPSK0 && bytes.Equal(ex.req, msg1) {
			return hostinfo, ex.resp
		}
	}
	return nil, nil
}

// Fragmentation & cookie handling for IX

func (m *ixHandshakeManager) reassemble(via ViaSender, packet []byte, h *header.H) (msg []byte, in inboundInfo, ok bool) {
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
		if m.answerRepeatMsg1(via, fh, sym, len(packet), now) {
			return nil, in, false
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

	case 2:
		if hh := m.queryIndex(h.RemoteIndex); hh != nil {
			msg, ok = m.collectMsg2Fragment(via, hh, h, fh, sym)
			return msg, inboundInfo{fragmented: true}, ok
		}
		return nil, in, false

	default:
		return nil, in, false
	}
}

func (m *ixHandshakeManager) answerRepeatMsg1(via ViaSender, fh fragment.Header, sym []byte, received int, now time.Time) bool {
	hostinfo := m.hm.mainHostMap.QueryReverseIndex(fh.FragID)
	if hostinfo == nil {
		return false
	}
	ex := hostinfo.handshakeExchange.Load()
	if ex == nil || ex.subtype() != header.HandshakeIXPSK0 || !fragment.Matches(ex.req, fh, sym) {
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
	m.answerAlreadySeen(via, hostinfo, ex.resp, inboundInfo{fragmented: true, validated: validated, received: got})
	return true
}

func (m *ixHandshakeManager) collectMsg2Fragment(via ViaSender, hh *HandshakeHostInfo, h *header.H, fh fragment.Header, sym []byte) ([]byte, bool) {
	hh.Lock()
	defer hh.Unlock()
	if m.queryIndex(hh.hostinfo.localIndexId) != hh || hh.machine == nil {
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

func (m *ixHandshakeManager) handleCookie(via ViaSender, packet []byte, h *header.H) {
	if len(packet) != fragCookieReplyLen {
		return
	}
	hh := m.queryIndex(h.RemoteIndex)
	if hh == nil {
		return
	}
	hh.Lock()
	defer hh.Unlock()
	if m.queryIndex(hh.hostinfo.localIndexId) != hh || hh.outbound == nil {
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
	if err := m.sendFragmented(m.hm, pkts, later, send, m.outboundRepairWanted(hh)); err != nil {
		m.hm.l.Debug("Failed to resend handshake with cookie", "to", via, "error", err)
	}
}

// Index & map management

func (m *ixHandshakeManager) allocateIndex(hh *HandshakeHostInfo) (uint32, error) {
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

func (m *ixHandshakeManager) complete(hh *HandshakeHostInfo, f *Interface) {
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

	m.unlockedDelete(hh)
	hm.mainHostMap.unlockedAddHostInfo(hostinfo, f)
	hm.ecmpGateways.markUp(hostinfo.vpnAddrs...)
}

func (m *ixHandshakeManager) deleteOutbound(hh *HandshakeHostInfo) {
	m.Lock()
	m.unlockedDelete(hh)
	m.Unlock()
}

func (m *ixHandshakeManager) deleteHostInfo(hostinfo *HostInfo) {
	m.Lock()
	defer m.Unlock()
	for _, addr := range hostinfo.vpnAddrs {
		if cur, ok := m.vpnIps[addr]; ok && cur.hostinfo == hostinfo {
			delete(m.vpnIps, addr)
		}
	}
	if len(m.vpnIps) == 0 {
		m.vpnIps = map[netip.Addr]*HandshakeHostInfo{}
	}
	if cur, ok := m.indexes[hostinfo.localIndexId]; ok && cur.hostinfo == hostinfo {
		delete(m.indexes, hostinfo.localIndexId)
		m.hm.pendingIndexes.CompareAndDelete(hostinfo.localIndexId, cur)
	}
	if len(m.indexes) == 0 {
		m.indexes = map[uint32]*HandshakeHostInfo{}
	}
	if m.hm.l.Enabled(context.Background(), slog.LevelDebug) {
		m.hm.l.Debug("Pending hostmap hostInfo deleted",
			"hostMap", map[string]any{"mapTotalSize": len(m.vpnIps),
				"vpnAddrs": hostinfo.vpnAddrs, "indexNumber": hostinfo.localIndexId, "remoteIndexNumber": hostinfo.remoteIndexId},
		)
	}
}

func (m *ixHandshakeManager) unlockedDelete(hh *HandshakeHostInfo) {
	hostinfo := hh.hostinfo
	for _, addr := range hostinfo.vpnAddrs {
		if cur, ok := m.vpnIps[addr]; ok && cur == hh {
			delete(m.vpnIps, addr)
		}
	}
	if len(m.vpnIps) == 0 {
		m.vpnIps = map[netip.Addr]*HandshakeHostInfo{}
	}
	if cur, ok := m.indexes[hostinfo.localIndexId]; ok && cur == hh {
		delete(m.indexes, hostinfo.localIndexId)
		m.hm.pendingIndexes.CompareAndDelete(hostinfo.localIndexId, hh)
	}
	if len(m.indexes) == 0 {
		m.indexes = map[uint32]*HandshakeHostInfo{}
	}
	if m.hm.l.Enabled(context.Background(), slog.LevelDebug) {
		m.hm.l.Debug("Pending hostmap hostInfo deleted",
			"hostMap", map[string]any{"mapTotalSize": len(m.vpnIps),
				"vpnAddrs": hostinfo.vpnAddrs, "indexNumber": hostinfo.localIndexId, "remoteIndexNumber": hostinfo.remoteIndexId},
		)
	}
}

func (m *ixHandshakeManager) copyPending(vpnAddr netip.Addr) *ControlHostInfo {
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

func (m *ixHandshakeManager) queryVpnAddr(vpnIp netip.Addr) *HostInfo {
	if hh := m.queryVpnIp(vpnIp); hh != nil {
		return hh.hostinfo
	}
	return nil
}

func (m *ixHandshakeManager) queryVpnIp(vpnIp netip.Addr) *HandshakeHostInfo {
	m.RLock()
	defer m.RUnlock()
	return m.vpnIps[vpnIp]
}

func (m *ixHandshakeManager) queryIndex(index uint32) *HandshakeHostInfo {
	m.RLock()
	defer m.RUnlock()
	return m.indexes[index]
}

func (m *ixHandshakeManager) queryIndexHostInfo(index uint32) *HostInfo {
	if hh := m.queryIndex(index); hh != nil {
		return hh.hostinfo
	}
	return nil
}

func (m *ixHandshakeManager) forEachVpnAddr(f controlEach) {
	m.RLock()
	defer m.RUnlock()
	for _, v := range m.vpnIps {
		f(v.hostinfo)
	}
}

func (m *ixHandshakeManager) forEachIndex(f controlEach) {
	m.RLock()
	defer m.RUnlock()
	for _, v := range m.indexes {
		f(v.hostinfo)
	}
}

func (m *ixHandshakeManager) pendingHostsLen() int {
	m.RLock()
	defer m.RUnlock()
	return len(m.vpnIps)
}

func (m *ixHandshakeManager) pendingIndexesLen() int {
	m.RLock()
	defer m.RUnlock()
	return len(m.indexes)
}
