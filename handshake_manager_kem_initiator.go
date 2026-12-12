package nebula

import (
	"context"
	"errors"
	"log/slog"
	"net/netip"
	"slices"
	"time"

	"github.com/slackhq/nebula/cert"
	"github.com/slackhq/nebula/handshake"
	"github.com/slackhq/nebula/handshake/fragment"
	"github.com/slackhq/nebula/header"
)

// kemInitiatorPhase is where an initiator's handshake stands.
type kemInitiatorPhase uint8

const (
	// kemIdle has no msg1: the handshake is new, could not write one yet, or is starting over. It holds no index.
	kemIdle kemInitiatorPhase = iota
	// kemAwaitMsg2 sends msg1 to every remote and relay the peer is known by.
	kemAwaitMsg2
	// kemAwaitMsg4 sends msg3 by the path msg2 came by.
	kemAwaitMsg4
	// kemEnded is done with, completed or given up, and out of the manager. Nothing leaves this phase.
	kemEnded
)

// kemInitiator is the handshake this node is making with one peer. Its lock, the one in HandshakeHostInfo, guards
// everything here except packetStore, which StartHandshake's callback fills under the manager's lock for as long as
// the handshake is in kemHandshakeManager.initiators.
//
// The tries of a message are counted in counter. msg1 and msg3 each get handshakes.retries of them, a try_interval
// further apart every time, and a handshake that starts over does so within the tries msg1 has left.
type kemInitiator struct {
	HandshakeHostInfo

	// vpnAddr is the address the handshake was asked for, its key in kemHandshakeManager.initiators.
	vpnAddr netip.Addr

	phase kemInitiatorPhase
	// flight is the message being sent: msg1 in kemAwaitMsg2, msg3 in kemAwaitMsg4.
	flight *handshakeFlight
	// timer is the generation of the retryTimer entry that is this handshake's next try.
	timer uint32

	// slots reassemble msg2.
	slots fragSlots
	// cookieTry is the try a cookie reply last had msg1 resent at once in, -1 before the first: one resend a try.
	cookieTry int64

	// ignoredRemotes and ignoredRelays are the paths a msg2 this handshake could not go on from came by. Nothing is
	// sent to or read from them until the handshake ends. msg2 proves nothing about its sender, so they are kept
	// here rather than blocked in the RemoteList every handshake with the peer shares, where a forged msg2 could
	// take a good address away for good.
	ignoredRemotes []netip.AddrPort
	ignoredRelays  []netip.Addr

	// peerVpnAddrs is what msg2's certificate says of the peer, kept for when msg4 proves the certificate is its own.
	peerVpnAddrs   []netip.Addr
	peerInNetworks bool
}

// kemRetry is an entry in kemHandshakeManager.retryTimer.
type kemRetry struct {
	hs    *kemInitiator
	timer uint32
}

func (m *kemHandshakeManager) startHandshake(vpnAddr netip.Addr, cacheCb func(*HandshakeHostInfo)) *HostInfo {
	hm := m.hm
	m.mu.Lock()

	if hs, ok := m.initiators[vpnAddr]; ok {
		// We are already trying to handshake with this vpn ip
		if cacheCb != nil {
			cacheCb(&hs.HandshakeHostInfo)
		}
		m.mu.Unlock()
		return hs.hostinfo
	}

	hs := &kemInitiator{
		HandshakeHostInfo: HandshakeHostInfo{
			hostinfo:  newOutboundHostInfo(vpnAddr, hm.lightHouse.QueryCache([]netip.Addr{vpnAddr})),
			startTime: time.Now(),
		},
		vpnAddr:   vpnAddr,
		cookieTry: -1,
	}
	m.initiators[vpnAddr] = hs
	hm.metricInitiated.Inc(1)
	m.retryTimer.Add(kemRetry{hs: hs}, hm.config.tryInterval)

	if cacheCb != nil {
		cacheCb(&hs.HandshakeHostInfo)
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

	m.mu.Unlock()
	hm.lightHouse.QueryServer(vpnAddr)
	// If this host came from a static_map hostname its addresses may have moved, retries will pick up anything new
	hs.hostinfo.remotes.ResolveHostnames()
	return hs.hostinfo
}

// schedule sets the handshake's next try, in place of the one it had.
func (m *kemHandshakeManager) schedule(hs *kemInitiator, after time.Duration) {
	hs.timer++
	m.retryTimer.Add(kemRetry{hs: hs, timer: hs.timer}, after)
}

// retry is a try coming due: the message being sent goes out again, a try_interval later each time, until the
// message has had its tries.
func (m *kemHandshakeManager) retry(r kemRetry) {
	hs := r.hs
	hs.Lock()
	defer hs.Unlock()
	if hs.phase == kemEnded || hs.timer != r.timer {
		return
	}

	if hs.counter >= m.hm.config.retries {
		m.timeout(hs)
		return
	}
	hs.counter++

	switch hs.phase {
	case kemIdle:
		if m.begin(hs) {
			m.broadcast(hs, false)
		}
	case kemAwaitMsg2:
		m.broadcast(hs, false)
	case kemAwaitMsg4:
		if m.hm.l.Enabled(context.Background(), slog.LevelDebug) {
			hs.hostinfo.logger(m.hm.l).Debug("Resending handshake message, not answered yet",
				"attempts", hs.counter,
				"handshake", mLogFields(uint64(hs.machine.MessageIndex()), hs.machine.Subtype()),
			)
		}
		m.sendMsg3(hs)
	}
	m.schedule(hs, m.hm.config.tryInterval*time.Duration(hs.counter))
}

// trigger is the lighthouse, or a static host map, having addresses for vpnAddr. A handshake that has not sent msg1
// sends it now instead of at its first try, and one that has sends it to the addresses that are new. Neither is a
// try: the handshake keeps its tries and its pace however often the lighthouse answers.
func (m *kemHandshakeManager) trigger(vpnAddr netip.Addr) {
	hs := m.initiator(vpnAddr)
	if hs == nil {
		return
	}
	hs.Lock()
	defer hs.Unlock()

	switch hs.phase {
	case kemIdle:
		if m.begin(hs) {
			m.broadcast(hs, false)
		}
	case kemAwaitMsg2:
		m.broadcast(hs, true)
	}
	// msg3 is bound to the path msg2 came by, where new addresses are no use to it.
}

// begin writes msg1 and makes it the flight. It reports false, leaving the handshake idle, when there is none to
// send: this node has no certificate to offer, or the message could not be written. The next try starts over, and
// the handshake ends as any unanswered one does.
func (m *kemHandshakeManager) begin(hs *kemInitiator) bool {
	hm := m.hm
	cs := hm.f.pki.getCertState()
	// StartHandshake's callback sets the override under mu.
	m.mu.RLock()
	override := hs.initiatingVersionOverride
	m.mu.RUnlock()
	v := selectInitVersion(cs, override, hs.hostinfo.vpnAddrs)
	if cs.GetCredential(v) == nil {
		hm.l.Error("Unable to handshake with host because no certificate is available",
			"vpnAddrs", hs.hostinfo.vpnAddrs, "certVersion", v)
		return false
	}

	machine, err := handshake.NewMachine(
		v, cs.GetCredential,
		hm.certVerifier(), func() (uint32, error) {
			index, err := m.reserveIndex(hs)
			if err == nil {
				hs.hostinfo.localIndexId = index
				m.indexed.Add(1)
			}
			return index, err
		},
		true, header.HandshakeIX1MLKEM,
	)
	if err != nil {
		hm.l.Error("Failed to create handshake machine", "vpnAddrs", hs.hostinfo.vpnAddrs, "error", err)
		return false
	}

	msg, err := machine.Initiate(nil)
	var flight *handshakeFlight
	if err == nil {
		flight, err = newFlight(msg, hs.hostinfo.localIndexId, nil)
	}
	if err != nil {
		hm.l.Error("Failed to initiate handshake", "vpnAddrs", hs.hostinfo.vpnAddrs, "error", err)
		m.releaseIndex(hs)
		return false
	}

	hs.machine = machine
	hs.flight = flight
	hs.phase = kemAwaitMsg2
	return true
}

// releaseIndex gives the handshake's local index back, so nothing sent to it finds the handshake again.
func (m *kemHandshakeManager) releaseIndex(hs *kemInitiator) {
	if index := hs.hostinfo.localIndexId; index != 0 {
		if m.hm.pendingIndexes.CompareAndDelete(index, hs) {
			m.indexed.Add(-1)
		}
		hs.hostinfo.localIndexId = 0
	}
}

// broadcast sends msg1 to the remotes the peer is known by and through its relays. With onlyNew, a lighthouse
// answering, it goes to the remotes the last send did not go to and to nothing if there are none.
func (m *kemHandshakeManager) broadcast(hs *kemInitiator, onlyNew bool) {
	hm := m.hm
	hostinfo := hs.hostinfo
	flight := hs.flight

	remotes := hostinfo.remotes.CopyAddrs(hm.mainHostMap.GetPreferredRanges())
	changed := !slices.Equal(remotes, hs.lastRemotes)
	targets := make([]netip.AddrPort, 0, len(remotes))
	for _, addr := range remotes {
		if slices.Contains(hs.ignoredRemotes, addr) || (onlyNew && slices.Contains(hs.lastRemotes, addr)) {
			continue
		}
		targets = append(targets, addr)
	}
	hs.lastRemotes = remotes
	if onlyNew && len(targets) == 0 {
		// If we didn't return here a lighthouse could cause us to aggressively send handshakes
		return
	}

	// This will generate a load of queries for hosts with only 1 ip
	// (such as ones registered to the lighthouse with only a private IP)
	// So we only do it one time after attempting 5 handshakes already.
	if !onlyNew && len(remotes) <= 1 && hs.counter == 5 {
		hm.lightHouse.QueryServer(hs.vpnAddr)
	}

	hsFields := mLogFields(uint64(hs.machine.MessageIndex()), header.HandshakeIX1MLKEM)
	now, later, err := flight.packets()
	if err != nil {
		hostinfo.logger(hm.l).Error("Failed to fragment handshake", "error", err, "handshake", hsFields)
		return
	}

	// stage 2 takes care of assigning the hostinfo.remote based on the first to reply
	var sentTo []netip.AddrPort
	for _, addr := range targets {
		err := m.transmit(now, later, func(p []byte) error { return hm.outside.WriteTo(p, addr) }, flight)
		if err != nil {
			// These repeat every attempt, so match the success log below and only shout when the remotes changed
			level := slog.LevelDebug
			if changed {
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
	}
	hm.f.relayManager.StartRelays(hm.f, hs.vpnAddr, hostinfo, &hs.lastRelays, func(send func([]byte) error) error {
		return m.transmit(now, later, send, flight)
	})

	// Don't be too noisy or confusing if we fail to send a handshake - if we don't get through we'll eventually log a timeout,
	// so only log when the list of remotes has changed
	level := slog.LevelDebug
	if changed {
		level = slog.LevelInfo
	}
	if hm.l.Enabled(context.Background(), level) {
		hostinfo.logger(hm.l).Log(context.Background(), level, "Handshake message sent",
			"udpAddrs", sentTo,
			"initiatorIndex", hostinfo.localIndexId,
			"handshake", hsFields,
		)
	}
}

// sendMsg3 sends the flight by the path it is bound to.
func (m *kemHandshakeManager) sendMsg3(hs *kemInitiator) {
	flight := hs.flight
	now, later, err := flight.packets()
	if err == nil {
		err = m.transmit(now, later, flight.path, flight)
	}
	if err != nil {
		hs.hostinfo.logger(m.hm.l).Debug("Failed to send handshake message", "error", err)
	}
}

// relayEstablished sends msg1 through a relay that just came up, rather than leaving it to the next try.
func (m *kemHandshakeManager) relayEstablished(target, relayAddr netip.Addr, send func([]byte) error) {
	hs := m.initiator(target)
	if hs == nil {
		return
	}
	hs.Lock()
	defer hs.Unlock()
	// msg3 stays on the path msg2 came by, and a new relay is not that path.
	if hs.phase != kemAwaitMsg2 || slices.Contains(hs.ignoredRelays, relayAddr) {
		return
	}
	now, later, err := hs.flight.packets()
	if err != nil {
		return
	}
	hs.hostinfo.logger(m.hm.l).Info("Send handshake via new relay", "relay", relayAddr)
	if err := m.transmit(now, later, send, hs.flight); err != nil {
		hs.hostinfo.logger(m.hm.l).Debug("Failed to send handshake via new relay", "relay", relayAddr, "error", err)
	}
}

// hears reports whether the handshake reads what comes by via: the remote allow list lets the peer be there, and no
// msg2 from there has cost the handshake a try already.
func (m *kemHandshakeManager) hears(hs *kemInitiator, via ViaSender) bool {
	if via.IsRelayed {
		return via.relayHI == nil || !slices.Contains(hs.ignoredRelays, via.relayHI.vpnAddrs[0])
	}
	return !slices.Contains(hs.ignoredRemotes, via.UdpAddr) && m.hm.allowRemote(via, hs.hostinfo.vpnAddrs)
}

// handleMsg4 reads the responder's confirmation sent to an initiator's index.
func (m *kemHandshakeManager) handleMsg4(via ViaSender, hs *kemInitiator, packet []byte, h *header.H) {
	hs.Lock()
	defer hs.Unlock()
	// A handshake that started over has another index, and what was sent to the old one is not for it.
	if hs.phase != kemAwaitMsg4 || hs.hostinfo.localIndexId != h.RemoteIndex || !m.hears(hs, via) {
		return
	}
	m.readMsg4(via, hs, packet)
}

// handleMsg2Fragment collects a fragment of msg2 and reads the message once it is whole.
func (m *kemHandshakeManager) handleMsg2Fragment(via ViaSender, hs *kemInitiator, h *header.H, fh fragment.Header, sym []byte) {
	hs.Lock()
	defer hs.Unlock()
	if hs.phase != kemAwaitMsg2 || hs.hostinfo.localIndexId != h.RemoteIndex || !m.hears(hs, via) {
		return
	}
	a := hs.slots.slotFor(fh)
	if a == nil {
		return
	}
	if ready, err := a.Add(fh, sym); err != nil || !ready {
		return
	}
	hs.slots.dropSlot(a)
	if msg, ok := m.decodeFragments(via, h, a); ok {
		m.readMsg2(via, hs, msg)
	}
}

// handleCookie reads a responder's cookie reply: it wants msg1 sent again as fragments carrying the cookie, to show
// this node receives at the address its msg1 came from.
func (m *kemHandshakeManager) handleCookie(via ViaSender, packet []byte, h *header.H) {
	if len(packet) != fragCookieReplyLen {
		return
	}
	hs, ok := m.pending(h.RemoteIndex).(*kemInitiator)
	if !ok {
		return
	}
	hs.Lock()
	defer hs.Unlock()
	// Only msg1 is ever asked for a cookie.
	if hs.phase != kemAwaitMsg2 || hs.hostinfo.localIndexId != h.RemoteIndex || !m.hears(hs, via) {
		return
	}
	flight := hs.flight
	var c fragment.Cookie
	copy(c[:], packet[header.Len:])
	flight.sender.SetCookie(c)

	// Anyone who knows the index can forge a reply, so its source may be an address of the forger's choosing: msg1
	// only goes back at once to where it was already sent, and once a try. The cookie rides on the next try anyway.
	if !via.IsRelayed && !slices.Contains(hs.lastRemotes, via.UdpAddr) {
		return
	}
	if hs.cookieTry == hs.counter {
		return
	}
	hs.cookieTry = hs.counter
	send, err := m.sendTo(via)
	if err != nil {
		m.hm.l.Debug("Failed to resend handshake with cookie", "to", via, "error", err)
		return
	}
	now, later, err := flight.packets()
	if err == nil {
		err = m.transmit(now, later, send, flight)
	}
	if err != nil {
		m.hm.l.Debug("Failed to resend handshake with cookie", "to", via, "error", err)
	}
}

// readMsg2 reads the responder's msg2 and answers it with msg3, by the path it came by.
//
// msg2 carries the responder's certificate but no proof the sender holds its key, that is msg4. So a msg2 the
// handshake can not go on from, written for our msg1 by another host, by us, or by someone with a certificate that
// does not verify, says nothing certain about the address it came from, and the Machine that read it is spent either
// way. The handshake starts over without that path, see restart.
func (m *kemHandshakeManager) readMsg2(via ViaSender, hs *kemInitiator, packet []byte) {
	hm := m.hm
	hostinfo := hs.hostinfo
	machine := hs.machine

	response, _, err := machine.ProcessPacket(nil, packet)
	if err != nil {
		if errors.Is(err, cert.ErrBlockListed) {
			hm.metricRejectedBlocklisted.Inc(1)
		}
		if !machine.Failed() {
			hm.l.Debug("Failed to process handshake packet", "vpnAddrs", hostinfo.vpnAddrs, "from", via, "error", err)
			return
		}
		hm.l.Warn("Failed to process handshake packet, starting over",
			"vpnAddrs", hostinfo.vpnAddrs, "from", via, "error", err)
		m.restart(hs, via)
		return
	}

	remoteCert := machine.PeerCert()
	if remoteCert == nil {
		hm.l.Error("Handshake msg2 did not produce a peer certificate", "vpnAddrs", hostinfo.vpnAddrs, "from", via)
		m.restart(hs, via)
		return
	}

	hsFields := mLogFields(uint64(machine.MessageIndex()), machine.Subtype())
	vpnAddrs, inNetworks, ok := hm.extractPeerVpnAddrs(via, remoteCert, "handshake", hsFields)
	if !ok {
		m.restart(hs, via)
		return
	}
	if !slices.Contains(vpnAddrs, hs.vpnAddr) {
		hm.l.Info("Incorrect host responded to handshake",
			"intendedVpnAddrs", hostinfo.vpnAddrs,
			"haveVpnNetworks", remoteCert.Certificate.Networks(),
			"from", via,
			"certName", remoteCert.Certificate.Name(),
			"certVersion", remoteCert.Certificate.Version(),
			"fingerprint", remoteCert.Fingerprint,
			"issuer", remoteCert.Certificate.Issuer(),
			"handshake", hsFields,
		)
		m.restart(hs, via)
		return
	}

	path, err := m.sendTo(via)
	var flight *handshakeFlight
	if err == nil {
		flight, err = newFlight(response, hostinfo.localIndexId, path)
	}
	if err != nil {
		hm.l.Error("Failed to send handshake message, starting over", "vpnAddrs", hostinfo.vpnAddrs, "from", via, "error", err)
		m.restart(hs, via)
		return
	}

	// msg1 is answered: its repairs are not wanted, nor the other msg2s still in pieces.
	hs.flight.cancelled.Store(true)
	hs.flight = flight
	hs.slots = fragSlots{}
	hs.peerVpnAddrs = vpnAddrs
	hs.peerInNetworks = inNetworks
	hs.phase = kemAwaitMsg4

	// msg3 has tries of its own, counted from now.
	hs.counter = 1
	m.sendMsg3(hs)
	m.schedule(hs, hm.config.tryInterval)
}

// restart starts the handshake over with a new msg1 after a msg2 it could not go on from came by via. The path is
// ignored for the rest of the handshake, and starting over is a try, so a handshake starts over no more often than
// it would have retried: when msg1 has had its tries, the handshake times out as an unanswered one does. What is
// queued for the tunnel stays queued.
func (m *kemHandshakeManager) restart(hs *kemInitiator, via ViaSender) {
	if !via.IsRelayed {
		if !slices.Contains(hs.ignoredRemotes, via.UdpAddr) {
			hs.ignoredRemotes = append(hs.ignoredRemotes, via.UdpAddr)
		}
	} else if via.relayHI != nil {
		if relay := via.relayHI.vpnAddrs[0]; !slices.Contains(hs.ignoredRelays, relay) {
			hs.ignoredRelays = append(hs.ignoredRelays, relay)
		}
	}

	m.dropFlight(hs)
	hs.phase = kemIdle
	if hs.counter >= m.hm.config.retries {
		m.timeout(hs)
		return
	}
	hs.counter++
	// The remotes are all new to the next msg1.
	hs.lastRemotes = nil
	if m.begin(hs) {
		m.broadcast(hs, false)
	}
	m.schedule(hs, m.hm.config.tryInterval*time.Duration(hs.counter))
}

// dropFlight lets go of the message being sent and everything that goes with it: its repairs, its Machine, its index
// and what came in answer to it.
func (m *kemHandshakeManager) dropFlight(hs *kemInitiator) {
	if hs.flight != nil {
		hs.flight.cancelled.Store(true)
		hs.flight = nil
	}
	m.releaseIndex(hs)
	hs.machine = nil
	hs.slots = fragSlots{}
	hs.peerVpnAddrs = nil
	hs.peerInNetworks = false
}

// readMsg4 reads the responder's confirmation, which proves the certificate in msg2 is its own, and puts the tunnel
// in the main hostmap.
func (m *kemHandshakeManager) readMsg4(via ViaSender, hs *kemInitiator, packet []byte) {
	hm := m.hm
	f := hm.f
	hostinfo := hs.hostinfo
	machine := hs.machine

	_, result, err := machine.ProcessPacket(nil, packet)
	if err != nil {
		if !machine.Failed() {
			hm.l.Debug("Failed to process handshake packet", "vpnAddrs", hostinfo.vpnAddrs, "from", via, "error", err)
			return
		}
		// Only the responder, holding the keys, gets a message this far, and it sent one that is not a confirmation.
		hm.l.Warn("Failed to process handshake packet, abandoning", "vpnAddrs", hostinfo.vpnAddrs, "from", via, "error", err)
		m.abandon(hs)
		return
	}

	cs, err := newConnectionStateFromResult(result)
	if err != nil {
		hm.l.Error("Discarding handshake with an invalid message index", "error", err, "vpnAddrs", hostinfo.vpnAddrs)
		m.abandon(hs)
		return
	}

	remoteCert := result.RemoteCert
	vpnAddrs := hs.peerVpnAddrs
	hostinfo.ConnectionState = cs
	hostinfo.remoteIndexId = result.RemoteIndex
	hostinfo.lastHandshakeTime = result.HandshakeTime
	hostinfo.vpnAddrs = vpnAddrs
	hostinfo.buildNetworks(f.myVpnNetworksTable, remoteCert.Certificate)
	if !via.IsRelayed {
		hostinfo.SetRemote(via.UdpAddr)
	} else {
		hostinfo.relayState.InsertRelayTo(via.relayHI.vpnAddrs[0])
	}

	m.complete(hs)

	duration := time.Since(hs.startTime).Nanoseconds()
	msg := "Handshake message received"
	if !hs.peerInNetworks {
		msg = "Handshake message received, but no vpnNetworks in common."
	}
	hm.l.Info(msg,
		"vpnAddrs", vpnAddrs,
		"from", via,
		"certName", remoteCert.Certificate.Name(),
		"certVersion", remoteCert.Certificate.Version(),
		"fingerprint", remoteCert.Fingerprint,
		"issuer", remoteCert.Certificate.Issuer(),
		"initiatorIndex", result.LocalIndex,
		"responderIndex", result.RemoteIndex,
		"handshake", mLogFields(uint64(machine.MessageIndex()), machine.Subtype()),
		"durationNs", duration,
		"sentCachedPackets", len(hs.packetStore),
	)

	// The handshake is out of initiators, so nothing is added to packetStore any more.
	hm.flushPacketStore(hostinfo, hs.packetStore)
	hs.packetStore = nil

	hostinfo.remotes.RefreshFromHandshake(vpnAddrs)
	f.metricHandshakes.Update(duration)

	// Don't wait for UpdateWorker
	if f.lightHouse.IsAnyLighthouseAddr(vpnAddrs) {
		f.lightHouse.TriggerUpdate()
	}
}

// complete moves the handshake's tunnel into the main hostmap and the handshake out of the manager, in one step
// under both locks so the peer is never without one or the other.
func (m *kemHandshakeManager) complete(hs *kemInitiator) {
	hm := m.hm
	hostinfo := hs.hostinfo
	hm.mainHostMap.Lock()
	m.mu.Lock()

	existingRemoteIndex, found := hm.mainHostMap.RemoteIndexes[hostinfo.remoteIndexId]
	if found && existingRemoteIndex != nil {
		// We have a collision, but this can happen since we can't control
		// the remote ID. Just log about the situation as a note.
		hostinfo.logger(hm.l).Info("New host shadows existing host remoteIndex", "collision", existingRemoteIndex.vpnAddrs)
	}

	hm.mainHostMap.unlockedAddHostInfo(hostinfo, hm.f)
	// The index is in the main hostmap before it leaves pendingIndexes, so it is never free to be given out again.
	if hm.pendingIndexes.CompareAndDelete(hostinfo.localIndexId, hs) {
		m.indexed.Add(-1)
	}
	m.unlockedForget(hs)

	m.mu.Unlock()
	hm.mainHostMap.Unlock()

	hs.flight.cancelled.Store(true)
	hs.flight = nil
	hs.machine = nil
	hm.ecmpGateways.markUp(hostinfo.vpnAddrs...)
}

// unlockedForget takes hs out of initiators and ends it. Callers hold hs and mu.
func (m *kemHandshakeManager) unlockedForget(hs *kemInitiator) {
	hs.phase = kemEnded
	if m.initiators[hs.vpnAddr] == hs {
		delete(m.initiators, hs.vpnAddr)
	}
	if len(m.initiators) == 0 {
		// A map never gives back the room it grew to.
		m.initiators = map[netip.Addr]*kemInitiator{}
	}
	if m.hm.l.Enabled(context.Background(), slog.LevelDebug) {
		m.hm.l.Debug("Pending hostmap hostInfo deleted",
			"hostMap", map[string]any{"mapTotalSize": len(m.initiators),
				"vpnAddrs": hs.hostinfo.vpnAddrs, "indexNumber": hs.hostinfo.localIndexId, "remoteIndexNumber": hs.hostinfo.remoteIndexId},
		)
	}
}

// timeout gives up a handshake whose message has had its tries.
func (m *kemHandshakeManager) timeout(hs *kemInitiator) {
	hm := m.hm
	fields := []any{
		"udpAddrs", hs.hostinfo.remotes.CopyAddrs(hm.mainHostMap.GetPreferredRanges()),
		"initiatorIndex", hs.hostinfo.localIndexId,
		"durationNs", time.Since(hs.startTime).Nanoseconds(),
	}
	if hs.machine != nil {
		fields = append(fields, "handshake", mLogFields(uint64(hs.machine.MessageIndex()), hs.machine.Subtype()))
	}
	hs.hostinfo.logger(hm.l).Info("Handshake timed out", fields...)
	hm.metricTimedOut.Inc(1)
	m.abandon(hs)
}

// abandon gives the handshake up: it leaves the manager with no tunnel made, whatever was queued for one is dropped,
// and the peer counts as down for multi-gateway routes unless a tunnel with it is still up.
func (m *kemHandshakeManager) abandon(hs *kemInitiator) {
	m.dropFlight(hs)
	m.mu.Lock()
	m.unlockedForget(hs)
	m.mu.Unlock()
	hs.packetStore = nil
	m.hm.maybeMarkECMPDown(hs.vpnAddr)
}

// deleteHostInfo gives up the handshake hostinfo is pending under, if it is one of ours.
func (m *kemHandshakeManager) deleteHostInfo(hostinfo *HostInfo) {
	var hs *kemInitiator
	m.mu.RLock()
	for _, addr := range hostinfo.vpnAddrs {
		if cur := m.initiators[addr]; cur != nil && cur.hostinfo == hostinfo {
			hs = cur
			break
		}
	}
	m.mu.RUnlock()
	if hs == nil {
		return
	}

	hs.Lock()
	defer hs.Unlock()
	if hs.phase != kemEnded {
		m.abandon(hs)
	}
}
