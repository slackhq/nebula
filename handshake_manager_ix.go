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

// ixOutbound is a pending classical 2-message Noise IX initiator handshake.
type ixOutbound struct {
	HandshakeHostInfo

	attempt uint64 // Monotonic outbound attempt ID, see ixRetry
	stage0  []byte // Initiator's msg1 packet, nil until built, resent on each retry
}

// ixRetry is an entry in ixHandshakeManager.OutboundHandshakeTimer. Entries stay
// in the wheel after their attempt ends, so each carries its attempt number and
// handleOutbound skips entries for an attempt that is no longer current. A number
// rather than a pointer keeps ended attempts collectable.
type ixRetry struct {
	vpnAddr netip.Addr
	attempt uint64
}

// ixHandshakeManager handles classical 2-message Noise IX handshakes
// (HandshakeIXPSK0), matching the pre-fragmentation IX behavior of f3552b53
// plus immediate send on relay establishment (#2088).
//
// Outbound initiators are tracked in vpnIps and indexes (1:1 once stage0 is
// built). Responders are stateless in this manager: a valid msg1 completes
// directly into mainHostMap and caches (msg1, msg2) on the resulting HostInfo
// for repeat detection.
type ixHandshakeManager struct {
	hm *HandshakeManager

	// Mutex for interacting with vpnIps, indexes, and attempts.
	// Lock order: hh.Lock -> mainHostMap -> ix.Lock -> lightHouse -> RemoteList.
	sync.RWMutex
	vpnIps   map[netip.Addr]*ixOutbound
	indexes  map[uint32]*ixOutbound
	attempts uint64

	OutboundHandshakeTimer *LockingTimerWheel[ixRetry]
}

func newIXHandshakeManager(hm *HandshakeManager) *ixHandshakeManager {
	return &ixHandshakeManager{
		hm:                     hm,
		vpnIps:                 map[netip.Addr]*ixOutbound{},
		indexes:                map[uint32]*ixOutbound{},
		OutboundHandshakeTimer: NewLockingTimerWheel[ixRetry](hm.config.tryInterval, hsTimeout(hm.config.retries, hm.config.tryInterval)),
	}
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
	if h.MessageCounter == 1 {
		m.beginHandshake(via, packet)
		return
	}

	// Continuation message must match a pending handshake by index.
	// Anything else is an orphaned packet (e.g., late retransmit after timeout) and is dropped.
	if hh := m.queryIndex(h.RemoteIndex); hh != nil {
		m.continueHandshake(via, hh, packet)
	}
}

func (m *ixHandshakeManager) startHandshake(vpnAddr netip.Addr, cacheCb func(*HandshakeHostInfo)) *HostInfo {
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
	hh := &ixOutbound{
		HandshakeHostInfo: HandshakeHostInfo{
			hostinfo:  hostinfo,
			startTime: time.Now(),
		},
		attempt: m.attempts,
	}
	m.vpnIps[vpnAddr] = hh
	hm.metricInitiated.Inc(1)
	m.OutboundHandshakeTimer.Add(ixRetry{vpnAddr: vpnAddr, attempt: hh.attempt}, hm.config.tryInterval)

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
	hostinfo.remotes.ResolveHostnames()
	return hostinfo
}

func (m *ixHandshakeManager) handleOutbound(r ixRetry, lighthouseTriggered bool) {
	vpnIp := r.vpnAddr
	hh := m.queryVpnIp(vpnIp)
	if hh == nil || (!lighthouseTriggered && hh.attempt != r.attempt) {
		return
	}
	hh.Lock()
	defer hh.Unlock()
	if m.queryVpnIp(vpnIp) != hh {
		return
	}

	hm := m.hm
	hostinfo := hh.hostinfo

	// If we are out of time, clean up
	if hh.counter >= hm.config.retries {
		m.timeoutHandshake(hh, vpnIp)
		return
	}

	// Increment the counter to increase our delay, linear backoff
	hh.counter++

	// Check if we have a handshake packet to transmit yet
	if hh.stage0 == nil {
		if !m.buildStage0Packet(hh) {
			m.OutboundHandshakeTimer.Add(r, hm.config.tryInterval*time.Duration(hh.counter))
			return
		}
	}

	hsFields := mLogFields(uint64(hh.machine.MessageIndex()), hh.machine.Subtype())

	remotes := hostinfo.remotes.CopyAddrs(hm.mainHostMap.GetPreferredRanges())
	remotesHaveChanged := !slices.Equal(remotes, hh.lastRemotes)

	// We only care about a lighthouse trigger if we have new remotes to send to.
	// This is a very specific optimization for a fast lighthouse reply.
	if lighthouseTriggered && !remotesHaveChanged {
		// If we didn't return here a lighthouse could cause us to aggressively send handshakes
		return
	}

	hh.lastRemotes = remotes

	// This will generate a load of queries for hosts with only 1 ip
	// (such as ones registered to the lighthouse with only a private IP)
	// So we only do it one time after attempting 5 handshakes already.
	if len(remotes) <= 1 && hh.counter == 5 {
		hm.lightHouse.QueryServer(vpnIp)
	}

	// Send the handshake to all known ips, stage 2 takes care of assigning the hostinfo.remote based on the first to reply
	var sentTo []netip.AddrPort
	hostinfo.remotes.ForEach(hm.mainHostMap.GetPreferredRanges(), func(addr netip.AddrPort, _ bool) {
		hm.messageMetrics.Tx(header.Handshake, hh.machine.Subtype(), 1)
		err := hm.outside.WriteTo(hh.stage0, addr)
		if err != nil {
			// These repeat every attempt, so match the success log below and only shout when the remotes changed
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
	})

	// Don't be too noisy or confusing if we fail to send a handshake - if we don't get through we'll eventually log a timeout,
	// so only log when the list of remotes has changed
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

	hm.f.relayManager.StartRelays(hm.f, vpnIp, hostinfo, &hh.lastRelays, func(send func([]byte) error) error {
		return send(hh.stage0)
	})

	// If a lighthouse triggered this attempt then we are still in the timer wheel and do not need to re-add
	if !lighthouseTriggered {
		m.OutboundHandshakeTimer.Add(r, hm.config.tryInterval*time.Duration(hh.counter))
	}
}

func (m *ixHandshakeManager) timeoutHandshake(hh *ixOutbound, vpnIp netip.Addr) {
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

// relayEstablished sends the pending IX handshake through a relay that just came up (#2088).
func (m *ixHandshakeManager) relayEstablished(target, relayAddr netip.Addr, send func([]byte) error) {
	hh := m.queryVpnIp(target)
	if hh == nil {
		return
	}
	hh.Lock()
	defer hh.Unlock()
	if m.queryVpnIp(target) != hh || hh.stage0 == nil {
		return
	}
	hh.hostinfo.logger(m.hm.l).Info("Send handshake via new relay", "relay", relayAddr)
	m.hm.messageMetrics.Tx(header.Handshake, header.HandshakeIXPSK0, 1)
	if err := send(hh.stage0); err != nil {
		hh.hostinfo.logger(m.hm.l).Debug("Failed to send handshake via new relay", "relay", relayAddr, "error", err)
	}
}

// buildStage0Packet creates the initial handshake packet for the initiator.
func (m *ixHandshakeManager) buildStage0Packet(hh *ixOutbound) bool {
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
		hm.f.l.Error("Failed to create handshake machine", "vpnAddrs", hh.hostinfo.vpnAddrs, "error", err)
		return false
	}

	msg, err := machine.Initiate(nil)
	if err != nil {
		hm.f.l.Error("Failed to initiate handshake", "vpnAddrs", hh.hostinfo.vpnAddrs, "error", err)
		// Initiate may have reserved an index before it failed. The next try reserves its own.
		m.releaseIndex(hh)
		return false
	}

	hh.stage0 = msg
	hh.machine = machine
	return true
}

// beginHandshake handles an incoming IX stage-1 packet by creating a responder
// Machine, completing the tunnel into mainHostMap, and sending msg2.
func (m *ixHandshakeManager) beginHandshake(via ViaSender, packet []byte) {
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
		f.l.Error("multi-message handshake responder is not supported", "from", via)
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

	connState, err := newConnectionStateFromResult(result)
	if err != nil {
		f.l.Error("Discarding handshake with an invalid message index", "error", err, "vpnAddrs", vpnAddrs)
		return
	}

	hostinfo := &HostInfo{
		ConnectionState:   connState,
		localIndexId:      result.LocalIndex,
		remoteIndexId:     result.RemoteIndex,
		vpnAddrs:          vpnAddrs,
		lastHandshakeTime: result.HandshakeTime,
		relayState: RelayState{
			relays:         nil,
			relayForByAddr: map[netip.Addr]*Relay{},
			relayForByIdx:  map[uint32]*Relay{},
		},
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
		"initiatorIndex", result.RemoteIndex,
		"responderIndex", result.LocalIndex,
		"handshake", mLogFields(uint64(machine.MessageIndex()), machine.Subtype()),
	)

	// packet aliases the listener's incoming buffer, so copy msg1 before storing.
	hostinfo.setHandshakeExchange(bytes.Clone(packet[header.Len:]), response)

	hostinfo.remotes = f.lightHouse.QueryCache(vpnAddrs)
	if !via.IsRelayed {
		hostinfo.SetRemote(via.UdpAddr)
	}
	hostinfo.buildNetworks(f.myVpnNetworksTable, remoteCert.Certificate)

	existing, err := hm.CheckAndComplete(hostinfo, f)
	if err != nil {
		m.handleCheckAndCompleteError(err, existing, hostinfo, via)
		return
	}

	m.sendHandshakeResponse(via, response, hostinfo, false)
	hostinfo.remotes.RefreshFromHandshake(vpnAddrs)

	// Don't wait for UpdateWorker
	if f.lightHouse.IsAnyLighthouseAddr(vpnAddrs) {
		f.lightHouse.TriggerUpdate()
	}
}

// continueHandshake feeds an incoming IX stage-2 packet to a pending initiator Machine.
func (m *ixHandshakeManager) continueHandshake(via ViaSender, hh *ixOutbound, packet []byte) {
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
		f.l.Error("No handshake machine available for continuation", "vpnAddrs", hostinfo.vpnAddrs, "from", via)
		m.deleteOutbound(hh)
		return
	}

	response, result, err := machine.ProcessPacket(nil, packet)
	if err != nil {
		if errors.Is(err, cert.ErrBlockListed) {
			hm.metricRejectedBlocklisted.Inc(1)
		}
		if machine.Failed() {
			f.l.Warn("Failed to process handshake packet, abandoning", "vpnAddrs", hostinfo.vpnAddrs, "from", via, "error", err)
			m.deleteOutbound(hh)
		} else {
			f.l.Debug("Failed to process handshake packet", "vpnAddrs", hostinfo.vpnAddrs, "from", via, "error", err)
		}
		return
	}

	if response != nil {
		m.sendHandshakeResponse(via, response, hostinfo, false)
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

	vpnNetworks := remoteCert.Certificate.Networks()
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
			m.deleteOutbound(hh)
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

		m.deleteOutbound(hh)
		m.startHandshake(hostinfo.vpnAddrs[0], func(newHH *HandshakeHostInfo) {
			newHH.hostinfo.remotes.BlockRemote(via)
			newHH.packetStore = hh.packetStore
			hh.packetStore = []*cachedPacket{}
		})
		// sendCloseTunnel may take the hostmap lock, so it must not run under the handshake
		// manager lock that startHandshake holds around the callback.
		hostinfo.vpnAddrs = vpnAddrs
		f.sendCloseTunnel(hostinfo)
		return
	}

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

	hostinfo.vpnAddrs = vpnAddrs
	hostinfo.buildNetworks(f.myVpnNetworksTable, remoteCert.Certificate)

	m.complete(hh, f)

	hm.flushPacketStore(hostinfo, hh.packetStore)

	hostinfo.remotes.RefreshFromHandshake(vpnAddrs)
	f.metricHandshakes.Update(duration)

	// Don't wait for UpdateWorker
	if f.lightHouse.IsAnyLighthouseAddr(vpnAddrs) {
		f.lightHouse.TriggerUpdate()
	}
}

func (m *ixHandshakeManager) sendHandshakeResponse(via ViaSender, msg []byte, hostinfo *HostInfo, cached bool) {
	if msg == nil {
		return
	}

	f := m.hm.f
	f.messageMetrics.Tx(header.Handshake, header.MessageSubType(msg[1]), 1)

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

	if !via.IsRelayed {
		fields := append(logFields, "from", via)
		err := f.outside.WriteTo(msg, via.UdpAddr)
		if err != nil {
			f.l.Error("Failed to send handshake message", append(fields, "error", err)...)
		} else {
			f.l.Info("Handshake message sent", fields...)
		}
	} else {
		if via.relay == nil {
			f.l.Error("Handshake send failed: both addr and via.relay are nil.")
			return
		}
		hostinfo.relayState.InsertRelayTo(via.relayHI.vpnAddrs[0])
		via.relayHI.relayState.UpdateRelayForByIdxState(via.relay.LocalIndex, Established)
		f.SendVia(via.relayHI, via.relay, msg, make([]byte, 12), make([]byte, mtu), false, 0)
		f.l.Info("Handshake message sent", append(logFields, "relay", via.relayHI.vpnAddrs[0])...)
	}
}

func (m *ixHandshakeManager) handleCheckAndCompleteError(err error, existing, hostinfo *HostInfo, via ViaSender) {
	if m.hm.logCheckAndCompleteError(err, existing, hostinfo, via, header.HandshakeIXPSK0, 1) {
		f := m.hm.f
		if existing.SetRemoteIfPreferred(f.hostMap, via) {
			f.SendMessageToVpnAddr(header.Test, header.TestRequest, hostinfo.vpnAddrs[0], []byte(""), make([]byte, 12, 12), make([]byte, mtu))
		}
		if ex := existing.handshakeExchange.Load(); ex != nil && ex.resp != nil {
			m.sendHandshakeResponse(via, ex.resp, existing, true)
		}
	}
}

// Index & map management

func (m *ixHandshakeManager) allocateIndex(hh *ixOutbound) (uint32, error) {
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

// releaseIndex gives back the local index reserved for hh, so nothing sent to it finds the handshake again. A
// handshake that is deleted releases the index it holds then; this is for one that goes on to reserve another.
func (m *ixHandshakeManager) releaseIndex(hh *ixOutbound) {
	m.Lock()
	defer m.Unlock()
	index := hh.hostinfo.localIndexId
	if cur, ok := m.indexes[index]; ok && cur == hh {
		delete(m.indexes, index)
		m.hm.pendingIndexes.CompareAndDelete(index, hh)
	}
	hh.hostinfo.localIndexId = 0
}

func (m *ixHandshakeManager) complete(hh *ixOutbound, f *Interface) {
	hm := m.hm
	hostinfo := hh.hostinfo
	hm.mainHostMap.Lock()
	defer hm.mainHostMap.Unlock()
	m.Lock()
	defer m.Unlock()

	existingRemoteIndex, found := hm.mainHostMap.RemoteIndexes[hostinfo.remoteIndexId]
	if found && existingRemoteIndex != nil {
		hostinfo.logger(hm.l).Info("New host shadows existing host remoteIndex", "collision", existingRemoteIndex.vpnAddrs)
	}

	hm.mainHostMap.unlockedAddHostInfo(hostinfo, f)
	m.unlockedDelete(hh)
	hm.ecmpGateways.markUp(hostinfo.vpnAddrs...)
}

func (m *ixHandshakeManager) deleteOutbound(hh *ixOutbound) {
	m.Lock()
	m.unlockedDelete(hh)
	m.Unlock()
}

func (m *ixHandshakeManager) deleteHostInfo(hostinfo *HostInfo) {
	m.Lock()
	defer m.Unlock()
	for _, addr := range hostinfo.vpnAddrs {
		if cur, ok := m.vpnIps[addr]; ok && cur.hostinfo == hostinfo {
			m.unlockedDelete(cur)
			return
		}
	}
	if cur, ok := m.indexes[hostinfo.localIndexId]; ok && cur.hostinfo == hostinfo {
		m.unlockedDelete(cur)
	}
}

func (m *ixHandshakeManager) unlockedDelete(hh *ixOutbound) {
	hostinfo := hh.hostinfo
	for _, addr := range hostinfo.vpnAddrs {
		if cur, ok := m.vpnIps[addr]; ok && cur == hh {
			delete(m.vpnIps, addr)
		}
	}
	if len(m.vpnIps) == 0 {
		m.vpnIps = map[netip.Addr]*ixOutbound{}
	}
	if cur, ok := m.indexes[hostinfo.localIndexId]; ok && cur == hh {
		delete(m.indexes, hostinfo.localIndexId)
		m.hm.pendingIndexes.CompareAndDelete(hostinfo.localIndexId, hh)
	}
	if len(m.indexes) == 0 {
		m.indexes = map[uint32]*ixOutbound{}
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

func (m *ixHandshakeManager) queryVpnIp(vpnIp netip.Addr) *ixOutbound {
	m.RLock()
	defer m.RUnlock()
	return m.vpnIps[vpnIp]
}

func (m *ixHandshakeManager) queryIndex(index uint32) *ixOutbound {
	m.RLock()
	defer m.RUnlock()
	return m.indexes[index]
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
