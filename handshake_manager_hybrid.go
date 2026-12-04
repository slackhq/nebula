package nebula

import (
	"bytes"
	"context"
	"errors"
	"log/slog"
	"net/netip"
	"sync"
	"time"

	"github.com/slackhq/nebula/cert"
	"github.com/slackhq/nebula/handshake"
	"github.com/slackhq/nebula/handshake/fragment"
	"github.com/slackhq/nebula/header"
	"github.com/slackhq/nebula/logging"
)

// A node on a hybrid curve makes hybrid handshakes, ix_hybrid, and nothing else, as a classical node makes classical
// ones: the curves never mix in a handshake, as P256 and Curve25519 do not.
//
// Handshakes with KEMs take three messages: a KEM authenticates a static key
// only by encapsulating to it, so msg2's skem authenticates the initiator and
// msg3's the responder. Unlike IX, the responder has to wait for one more
// message and the initiator finishes by sending rather than receiving:
//
//   - The responder answers msg1 with msg2 and keeps the handshake pending under
//     its local index until msg3 arrives. Data for that index is dropped quietly
//     meanwhile, it must not draw a RecvError. Once msg3 verifies the tunnel
//     goes live and an empty TestReply tells the initiator so.
//   - The initiator has the keys as soon as it writes msg3, so the tunnel goes
//     live then, readable only by the real responder. msg3 is resent with fresh
//     symbols until something from the responder decrypts, and if nothing does
//     within the handshake timeout the tunnel is closed.

const (
	// hybridMsg3MaxLen bounds the msg3 a pending responder reassembles. msg3 is
	// a ciphertext and two tags, about 1.6KB.
	hybridMsg3MaxLen = 4096
)

// hybridConfirm is an initiator's completed hybrid handshake that has not yet
// heard from the responder.
type hybridConfirm struct {
	hostinfo     *HostInfo
	sender       *fragment.Sender
	send         func([]byte) error
	handshakeLen uint64 // messages the handshake took, which the replay window was seeded with
	deadline     time.Time
	next         time.Time
	attempts     int
}

// hybridState holds the initiators' hybrid handshakes waiting on their last step. A responder waiting on its own, msg3,
// is in the HandshakeManager's indexes like any pending handshake, marked responder.
type hybridState struct {
	confirmsMu sync.Mutex
	confirms   map[*HostInfo]*hybridConfirm
}

func newHybridState() hybridState {
	return hybridState{confirms: map[*HostInfo]*hybridConfirm{}}
}

// patternOf is the handshake pattern a handshake subtype names, fragmented or not.
func patternOf(st header.MessageSubType) header.MessageSubType {
	if p, ok := header.FragmentedPattern(st); ok {
		return p
	}
	return st
}

// patternFor is the handshake pattern a node on curve makes.
func patternFor(curve cert.Curve) header.MessageSubType {
	if curve.Hybrid() {
		return header.HandshakeIXHybrid
	}
	return header.HandshakeIXPSK0
}

// ownPattern is the handshake pattern this node makes, by the curve of its certificate, and 0 when it has none.
func (hm *HandshakeManager) ownPattern() header.MessageSubType {
	cs := hm.f.pki.getCertState()
	cred := cs.GetCredential(cs.DefaultVersion())
	if cred == nil {
		return 0
	}
	return patternFor(cred.Cert.Curve())
}

// answersPattern reports whether this node can answer a msg1 of subtype: a hybrid one only on a hybrid curve, a
// classical one only on a classical curve. One it can not is a peer on the other curve, likely a node left behind in a
// migration, so it is logged at Info, rate limited, before any work is done for it.
func (hm *HandshakeManager) answersPattern(via ViaSender, subtype header.MessageSubType) bool {
	cs := hm.f.pki.getCertState()
	cred := cs.GetCredential(cs.DefaultVersion())
	if cred == nil {
		return true // beginHandshake says why
	}
	mine := patternFor(cred.Cert.Curve())
	theirs := patternOf(subtype)
	if mine == theirs {
		return true
	}
	if l, ok := logging.RateLimited(hm.l, hm.curveLimiter); ok {
		l.Info("Dropping handshake from a peer on another curve",
			"from", via,
			"style", header.SubTypeName(header.Handshake, theirs),
			"ours", header.SubTypeName(header.Handshake, mine),
			"curve", cred.Cert.Curve().String(),
		)
	}
	return false
}

// resendPendingHybrid answers a repeat of a msg1 a pending responder already answered with its msg2 again, fresh
// symbols on the path this copy came by, rather than starting a second handshake for it. It reports whether it did.
// Repeats are normally recognised fragment by fragment before they are reassembled, see answerRepeat; this catches a
// copy reassembled anyway, one whose fragments started arriving before the responder was registered.
func (hm *HandshakeManager) resendPendingHybrid(via ViaSender, packet []byte, in msg1Info) bool {
	var hostinfo *HostInfo
	hm.RLock()
	for _, hh := range hm.indexes {
		if hh.responder && bytes.Equal(hh.hostinfo.HandshakePacket[handshakePacketStage0], packet[header.Len:]) {
			hostinfo = hh.hostinfo
			break
		}
	}
	hm.RUnlock()
	if hostinfo == nil {
		return false
	}
	hm.answerAlreadySeen(via, hostinfo, in)
	return true
}

// completedBy returns the tunnel to addr that msg1 packet already made, or nil.
func (hm *HandshakeManager) completedBy(addr netip.Addr, packet []byte) *HostInfo {
	hm.mainHostMap.RLock()
	defer hm.mainHostMap.RUnlock()
	for _, hostinfo := range hm.mainHostMap.unlockedGetHostList(addr) {
		if bytes.Equal(hostinfo.HandshakePacket[handshakePacketStage0], packet[header.Len:]) {
			return hostinfo
		}
	}
	return nil
}

// awaitMsg3 keeps a responder's hybrid handshake pending after msg1, under the
// local index the Machine put in msg2, and sends msg2.
func (hm *HandshakeManager) awaitMsg3(via ViaSender, machine *handshake.Machine, packet, response []byte, in msg1Info) {
	f := hm.f

	remoteCert := machine.PeerCert()
	if remoteCert == nil {
		f.l.Error("Handshake did not produce a peer certificate", "from", via)
		return
	}
	vpnAddrs, anyVpnAddrsInCommon, ok := hm.validatePeerCert(via, remoteCert)
	if !ok {
		return
	}
	// A repeat of a msg1 whose tunnel is already up, the initiator having retried before msg2 reached it, is answered
	// with the msg2 it already has, as a classical repeat is.
	if existing := hm.completedBy(vpnAddrs[0], packet); existing != nil {
		hm.answerAlreadySeen(via, existing, in)
		return
	}
	var rh header.H
	if err := rh.Parse(response); err != nil {
		return
	}

	hostinfo := &HostInfo{
		localIndexId:  machine.LocalIndex(),
		remoteIndexId: rh.RemoteIndex,
		vpnAddrs:      vpnAddrs,
		// A hybrid msg1 is always fragmented, so packet is the one the fragment
		// table reassembled, not the listener's buffer, and nothing else holds it.
		HandshakePacket: map[uint8][]byte{
			handshakePacketStage0: packet[header.Len:],
			handshakePacketStage2: response,
		},
		relayState: RelayState{
			relays:         nil,
			relayForByAddr: map[netip.Addr]*Relay{},
			relayForByIdx:  map[uint32]*Relay{},
		},
	}
	hostinfo.remotes = f.lightHouse.QueryCache(vpnAddrs)
	if !via.IsRelayed {
		hostinfo.SetRemote(via.UdpAddr)
	}
	hh := &HandshakeHostInfo{
		hostinfo:  hostinfo,
		startTime: time.Now(),
		machine:   machine,
		responder: true,
	}

	// msg3 finds hh as soon as it is registered, so hold it until msg2 is on its way.
	hh.Lock()
	defer hh.Unlock()
	if !hm.registerHybridResponder(hh) {
		// The index is in msg2 already, so drop the handshake as a classical responder does; the initiator's retry
		// gets another.
		f.l.Error("Failed to add HostInfo due to localIndex collision",
			"vpnAddrs", vpnAddrs, "from", via, "responderIndex", hostinfo.localIndexId)
		return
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
		"handshake", m{"stage": uint64(machine.MessageIndex()), "style": header.SubTypeName(header.Handshake, machine.Subtype())},
	)

	hm.sendHandshakeResponse(via, response, hostinfo, false, in)
}

// continueHybridResponder collects msg3 fragments for hh, a pending responder, and
// completes the tunnel once they decode and verify.
func (hm *HandshakeManager) continueHybridResponder(via ViaSender, hh *HandshakeHostInfo, h *header.H, fh fragment.Header, sym []byte) {
	if fh.MsgLen > hybridMsg3MaxLen {
		return
	}

	hh.Lock()
	defer hh.Unlock()
	if !hm.stillPending(hh, h.RemoteIndex) || fh.FragID != hh.hostinfo.remoteIndexId {
		return
	}

	if hh.msg3 == nil {
		a, err := fragment.NewAssembly(fh)
		if err != nil {
			return
		}
		hh.msg3 = a
	}
	ready, err := hh.msg3.Add(fh, sym)
	if errors.Is(err, fragment.ErrMismatch) {
		hh.msg3 = nil
		return
	}
	if err != nil || !ready {
		return
	}
	pkt, err := hh.msg3.Decode(make([]byte, header.Len))
	hh.msg3 = nil
	if err != nil {
		hm.l.Debug("failed to decode handshake fragments", "from", via, "error", err)
		return
	}

	_, result, err := hh.machine.ProcessPacket(nil, reassembled(h, pkt))
	if err != nil {
		if hh.machine.Failed() {
			hm.l.Warn("Failed to process handshake packet, abandoning",
				"vpnAddrs", hh.hostinfo.vpnAddrs, "from", via, "error", err)
			hm.forgetHybridResponder(hh)
		} else {
			hm.l.Debug("Failed to process handshake packet",
				"vpnAddrs", hh.hostinfo.vpnAddrs, "from", via, "error", err)
		}
		return
	}
	if result == nil {
		return
	}
	hm.completeHybridResponder(via, hh, result)
}

// completeHybridResponder brings up the tunnel of a responder whose msg3 verified.
// The caller must hold hh.Lock.
func (hm *HandshakeManager) completeHybridResponder(via ViaSender, hh *HandshakeHostInfo, result *handshake.Result) {
	f := hm.f
	hostinfo := hh.hostinfo
	machine := hh.machine
	defer hm.forgetHybridResponder(hh)

	cs, err := newConnectionStateFromResult(result)
	if err != nil {
		f.l.Error("Discarding handshake with an invalid message index", "error", err, "vpnAddrs", hostinfo.vpnAddrs)
		return
	}
	hostinfo.ConnectionState = cs
	hostinfo.lastHandshakeTime = result.HandshakeTime
	// The initiator sends msg3 by the path its msg2 got through, so that path
	// works both ways: send by it. A relayed msg3 also means the direct address
	// learned from msg1 may only work toward us, so forget it and let traffic,
	// the confirmation first, go by the relay.
	if !via.IsRelayed {
		hostinfo.SetRemote(via.UdpAddr)
	} else {
		hostinfo.remote.Store(nil)
		hostinfo.relayState.InsertRelayTo(via.relayHI.vpnAddrs[0])
	}
	remoteCert := result.RemoteCert
	hostinfo.buildNetworks(f.myVpnNetworksTable, remoteCert.Certificate)

	existing, err := hm.CheckAndComplete(hostinfo, handshakePacketStage0, f)
	if err != nil {
		hm.handleCheckAndCompleteError(err, existing, hostinfo, via, machine.Subtype(), msg1Info{fragmented: true, validated: true})
		return
	}

	f.l.Info("Handshake completed",
		"vpnAddrs", hostinfo.vpnAddrs,
		"from", via,
		"certName", remoteCert.Certificate.Name(),
		"certVersion", remoteCert.Certificate.Version(),
		"fingerprint", remoteCert.Fingerprint,
		"issuer", remoteCert.Certificate.Issuer(),
		"initiatorIndex", result.RemoteIndex,
		"responderIndex", result.LocalIndex,
		"handshake", m{"stage": uint64(machine.MessageIndex()), "style": header.SubTypeName(header.Handshake, machine.Subtype())},
		"durationNs", time.Since(hh.startTime).Nanoseconds(),
	)

	// Let the initiator know, even if there is no traffic to do it. Should this be lost, the initiator asks.
	hm.sendHybridTest(hostinfo, header.TestReply)

	hostinfo.remotes.RefreshFromHandshake(hostinfo.vpnAddrs)
	if f.lightHouse.IsAnyLighthouseAddr(hostinfo.vpnAddrs) {
		f.lightHouse.TriggerUpdate()
	}
}

// sendHybridTest sends an empty test packet over a new hybrid tunnel: a responder's TestReply confirms the handshake to
// the initiator, and an initiator's TestRequest asks a responder that already has the tunnel to confirm it again.
func (hm *HandshakeManager) sendHybridTest(hostinfo *HostInfo, st header.MessageSubType) {
	// The packet is empty, so even relayed it is just two headers and two tags.
	cs := hostinfo.ConnectionState
	out := make([]byte, 2*(header.Len+cs.eKey.Overhead()))
	hm.f.send(header.Test, st, cs, hostinfo, []byte{}, make([]byte, 12, 12), out)
}

// registerHybridResponder makes hh findable by its local index, for msg3. It reports false when the index is taken.
func (hm *HandshakeManager) registerHybridResponder(hh *HandshakeHostInfo) bool {
	hm.mainHostMap.RLock()
	defer hm.mainHostMap.RUnlock()
	hm.Lock()
	defer hm.Unlock()

	index := hh.hostinfo.localIndexId
	_, inPending := hm.indexes[index]
	_, inMain := hm.mainHostMap.Indexes[index]
	if inPending || inMain {
		return false
	}
	hm.indexes[index] = hh
	return true
}

// forgetHybridResponder releases a pending responder's index.
func (hm *HandshakeManager) forgetHybridResponder(hh *HandshakeHostInfo) {
	hm.Lock()
	defer hm.Unlock()
	idx := hh.hostinfo.localIndexId
	if hm.indexes[idx] == hh {
		delete(hm.indexes, idx)
	}
}

// isHybridResponder reports whether index belongs to a responder still waiting
// for msg3, whose initiator may already be sending data.
func (hm *HandshakeManager) isHybridResponder(index uint32) bool {
	hm.RLock()
	defer hm.RUnlock()
	hh := hm.indexes[index]
	return hh != nil && hh.responder
}

// expireHybridResponders drops responders that never got their msg3.
func (hm *HandshakeManager) expireHybridResponders(now time.Time) {
	hm.Lock()
	defer hm.Unlock()
	timeout := hsTimeout(hm.config.retries, hm.config.tryInterval)
	for idx, hh := range hm.indexes {
		if hh.responder && now.After(hh.startTime.Add(timeout)) {
			delete(hm.indexes, idx)
		}
	}
}

// startHybridConfirm sends an initiator's msg3 and keeps resending it until the
// responder is heard from on the new tunnel. It returns false, having closed the
// tunnel, when msg3 can not be sent at all.
func (hm *HandshakeManager) startHybridConfirm(via ViaSender, hostinfo *HostInfo, msg3 []byte, handshakeLen uint64) bool {
	// The tunnel is already up. If msg3 can not go out at all, the responder can never complete it and nothing would
	// ever close it, so close it now and let the next packet start over.
	fail := func(msg string, err error) bool {
		hostinfo.logger(hm.l).Error(msg+", closing tunnel", "error", err)
		hm.f.closeTunnel(hostinfo)
		return false
	}
	s, err := fragment.NewSender(msg3, hostinfo.localIndexId)
	if err != nil {
		return fail("Failed to fragment handshake", err)
	}
	send, err := hm.sendTo(via)
	if err != nil {
		return fail("Failed to send handshake message", err)
	}

	now := time.Now()
	c := &hybridConfirm{
		hostinfo:     hostinfo,
		sender:       s,
		send:         send,
		handshakeLen: handshakeLen,
		deadline:     now.Add(hsTimeout(hm.config.retries, hm.config.tryInterval)),
		next:         now.Add(hm.config.tryInterval),
		attempts:     1,
	}
	hm.hybrid.confirmsMu.Lock()
	hm.hybrid.confirms[hostinfo] = c
	hm.hybrid.confirmsMu.Unlock()
	hm.sendHybridMsg3(c)
	return true
}

func (hm *HandshakeManager) sendHybridMsg3(c *hybridConfirm) {
	pkts, later, err := c.sender.Attempt(fragment.DefaultRepair(c.sender.Layout().K))
	if err != nil {
		return
	}
	// The repair goes out with the data rather than after the repair delay: the
	// packets cached during the handshake go out right behind msg3, and the
	// responder drops whatever arrives before msg3 completes. With the repair
	// trailing, losing either data fragment would cost them. msg3 is four
	// packets, too short for the tail drop the delay guards against.
	if err := hm.sendFragmented(append(pkts, later...), nil, c.send, repairOwner{}); err != nil {
		c.hostinfo.logger(hm.l).Debug("Failed to send handshake message", "error", err)
	}
}

// tickHybridConfirms resends msg3 to responders not heard from yet, and closes
// tunnels whose responder never was.
func (hm *HandshakeManager) tickHybridConfirms(now time.Time) {
	var resend, closing []*hybridConfirm
	hm.hybrid.confirmsMu.Lock()
	for hostinfo, c := range hm.hybrid.confirms {
		switch {
		case hm.mainHostMap.QueryIndex(hostinfo.localIndexId) != hostinfo:
			delete(hm.hybrid.confirms, hostinfo)
		case hostinfo.ConnectionState.heardFromPeer(c.handshakeLen):
			delete(hm.hybrid.confirms, hostinfo)
		case now.After(c.deadline):
			delete(hm.hybrid.confirms, hostinfo)
			closing = append(closing, c)
		case !now.Before(c.next):
			c.attempts++
			c.next = now.Add(hm.config.tryInterval * time.Duration(c.attempts))
			resend = append(resend, c)
		}
	}
	hm.hybrid.confirmsMu.Unlock()

	for _, c := range resend {
		if hm.l.Enabled(context.Background(), slog.LevelDebug) {
			c.hostinfo.logger(hm.l).Debug("Resending handshake message, responder not heard from yet", "attempts", c.attempts)
		}
		hm.sendHybridMsg3(c)
		// A responder that has the tunnel already takes no more msg3s: its confirmation was lost, so ask for another
		// over the tunnel, which it answers as it does any test.
		hm.sendHybridTest(c.hostinfo, header.TestRequest)
	}
	for _, c := range closing {
		c.hostinfo.logger(hm.l).Info("Responder never confirmed the handshake, closing tunnel",
			"localIndex", c.hostinfo.localIndexId, "remoteIndex", c.hostinfo.remoteIndexId)
		hm.f.closeTunnel(c.hostinfo)
	}
}
