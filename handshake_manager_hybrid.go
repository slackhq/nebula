package nebula

import (
	"bytes"
	"net/netip"
	"time"

	"github.com/slackhq/nebula/cert"
	"github.com/slackhq/nebula/handshake"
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
//     live then, readable only by the real responder. The handshake has not
//     ended, though: it is confirming, see outboundMessage. msg3 is resent with fresh
//     symbols until something from the responder decrypts, and if nothing does
//     within the handshake timeout the tunnel is closed.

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

// alreadyAnswered returns the responder side of a handshake with addr that this msg1 already started: the tunnel it
// made, or a responder still waiting for msg3. It returns nil for a msg1 not seen before.
//
// Repeats that come as fragments are normally recognised fragment by fragment and never get this far, see
// answerRepeat. This catches a repeat that came whole, and one reassembled anyway because its fragments started
// arriving before the first copy was answered.
func (hm *HandshakeManager) alreadyAnswered(addr netip.Addr, msg1 []byte) *HostInfo {
	hm.mainHostMap.RLock()
	for _, hostinfo := range hm.mainHostMap.unlockedGetHostList(addr) {
		if bytes.Equal(hostinfo.HandshakePacket[handshakePacketStage0], msg1) {
			hm.mainHostMap.RUnlock()
			return hostinfo
		}
	}
	hm.mainHostMap.RUnlock()

	hm.RLock()
	defer hm.RUnlock()
	for _, hh := range hm.indexes {
		if !hh.machine.Initiator() && bytes.Equal(hh.hostinfo.HandshakePacket[handshakePacketStage0], msg1) {
			return hh.hostinfo
		}
	}
	return nil
}

// continueAsResponder reads msg3 for hh, a pending responder, and brings the
// tunnel up once it verifies. fragmented says msg3 came as fragments.
func (hm *HandshakeManager) continueAsResponder(via ViaSender, hh *HandshakeHostInfo, packet []byte, fragmented bool) {
	hh.Lock()
	defer hh.Unlock()
	if hm.queryIndex(hh.hostinfo.localIndexId) != hh {
		// Timed out and deleted before we took the lock.
		return
	}

	defer hm.settle(hh)

	_, result, err := hh.machine.ProcessPacket(nil, packet)
	if err != nil {
		if hh.machine.State() == handshake.StateFailed {
			hm.l.Warn("Failed to process handshake packet, abandoning",
				"vpnAddrs", hh.hostinfo.vpnAddrs, "from", via, "error", err)
		} else {
			hm.l.Debug("Failed to process handshake packet",
				"vpnAddrs", hh.hostinfo.vpnAddrs, "from", via, "error", err)
		}
		return
	}
	if hh.machine.State() == handshake.StateAwaitingPeer {
		return
	}

	// The initiator sends msg3 by the path its msg2 got through, so that path
	// works both ways: send by it. A relayed msg3 also means the direct address
	// learned from msg1 may only work toward us, so forget it and let traffic,
	// the confirmation first, go by the relay.
	hostinfo := hh.hostinfo
	if !via.IsRelayed {
		hostinfo.SetRemote(via.UdpAddr)
	} else {
		hostinfo.remote.Store(nil)
		hostinfo.relayState.InsertRelayTo(via.relayHI.vpnAddrs[0])
	}
	if !hm.finishResponder(via, hostinfo, result, hh.machine.Subtype(), msg1Info{fragmented: fragmented, validated: true}) {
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
		"handshake", m{"stage": uint64(hh.machine.MessageIndex()), "style": header.SubTypeName(header.Handshake, hh.machine.Subtype())},
		"durationNs", time.Since(hh.startTime).Nanoseconds(),
	)

	// Let the initiator know, even if there is no traffic to do it. Should this be lost, the initiator asks.
	hm.sendTest(hostinfo, header.TestReply)
}

// expireHybridResponders drops responders that never got their msg3.
func (hm *HandshakeManager) expireHybridResponders(now time.Time) {
	hm.Lock()
	defer hm.Unlock()
	timeout := hsTimeout(hm.config.retries, hm.config.tryInterval)
	for idx, hh := range hm.indexes {
		if !hh.machine.Initiator() && now.After(hh.startTime.Add(timeout)) {
			delete(hm.indexes, idx)
		}
	}
}
