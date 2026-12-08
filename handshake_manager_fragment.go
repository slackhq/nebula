package nebula

import (
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha512"
	"encoding/binary"
	"errors"
	"fmt"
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

// A handshake message too big for one packet, a certificate carrying many groups, names or networks say, travels as
// fragments: Reed-Solomon coded symbols of at most fragment.MaxPacketLen bytes each, marked by the fragmented form of
// the handshake subtype, such as header.HandshakeIXPSK0Fragmented, so it never relies on IP fragmentation. See
// handshake/fragment for the wire format. The handshake itself is unchanged: a fragmented message is reassembled into
// the packet the handshake Machine would have received unfragmented.

const (
	// repairDelayDivisor sets the default handshakes.repair_delay, how long repair fragments trail the data fragments,
	// as a fraction of the retry interval: 10ms at the default 100ms.
	repairDelayDivisor = 10

	// fragAmplification bounds what a responder sends in reply to an unvalidated address, as a multiple of what it
	// received from it.
	fragAmplification = 3

	// maxFragSlots is how many concurrent fragmented continuation messages (by FragID) a pending handshake reassembles.
	maxFragSlots = 2
)

// fragTransport holds the fragment transport state embedded in HandshakeManager.
type fragTransport struct {
	// frag holds the fragment settings, swapped on reload.
	frag atomic.Pointer[fragmentConfig]
	// stopped is set when Run returns; repairWanted sends nothing once it is.
	stopped atomic.Bool
	// fragTable reassembles msg1 fragments from senders not yet authenticated, and cookies ask senders to validate
	// their address under load or before a big answer.
	fragTable *fragment.Table[fragKey, fragSource]
	cookies   *fragCookies
}

// fragPeerState holds per-handshake fragment reassembly and cookie state embedded in HandshakeHostInfo.
type fragPeerState struct {
	fragSlots      [maxFragSlots]fragSlot // Incoming continuation fragments being reassembled, keyed by FragID
	cookieResendAt time.Time              // Last immediate resend prompted by a cookie reply
}

// outboundMessage is the initiator's current handshake message, kept for retries.
// A first message has sendOnReturnPath == nil and is broadcast to all known remotes
// and relays. Any later message is bound to the path the peer answered on.
type outboundMessage struct {
	msg              []byte           // Whole message as one packet
	sender           *fragment.Sender // Fragment sender, when traveling as fragments
	sendOnReturnPath func([]byte) error
	replaced         atomic.Bool // Set when superseded by a later message, cancelling delayed repairs
}

// packets returns the packets for one attempt: now to send immediately, and later after the repair delay.
func (o *outboundMessage) packets() (now, later [][]byte, err error) {
	if o.sender == nil {
		return [][]byte{o.msg}, nil, nil
	}
	return o.sender.Attempt(fragment.DefaultRepair(o.sender.Layout().K))
}

// wireSubtype returns the subtype sent on the wire for this outbound message (fragmented or plain).
func (o *outboundMessage) wireSubtype(base header.MessageSubType) header.MessageSubType {
	if o != nil && o.sender != nil {
		if f, ok := header.FragmentedSubtype(base); ok {
			return f
		}
	}
	return base
}

// firstMessage returns hh's outbound message if it is still broadcasting msg1.
func (hh *HandshakeHostInfo) firstMessage() *outboundMessage {
	if hh.phase() != phaseBroadcasting {
		return nil
	}
	return hh.outbound
}

// repairOwner is the owner of the delayed repair for a send of hh's outbound message.
func (hh *HandshakeHostInfo) repairOwner() repairOwner {
	return repairOwner{hostinfo: hh.hostinfo, pendingOnly: true, message: hh.outbound}
}

// responseRepairOwner is the owner of the delayed repair for a responder's msg2.
func responseRepairOwner(hostinfo *HostInfo) repairOwner {
	return repairOwner{hostinfo: hostinfo, pendingOnly: hostinfo.ConnectionState == nil}
}

func (hm *HandshakeManager) initFragmentTransport(cfg fragmentConfig) {
	hm.frag.Store(&cfg)
	hm.fragTable = fragment.NewTable[fragKey, fragSource](fragTableConfig)
	hm.cookies = newFragCookies(time.Now())
}

func (hm *HandshakeManager) stopFragmentTransport() {
	hm.stopped.Store(true)
}

func (hm *HandshakeManager) tickFragmentTransport(now time.Time) {
	hm.fragTable.Expire(now)
	hm.cookies.tick(now)
}

// receivePacket handles an incoming handshake packet, reassembling fragments or handling cookies
// transparently before delivering a complete message to handleMessage.
func (hm *HandshakeManager) receivePacket(via ViaSender, packet []byte, h *header.H) {
	if _, fragmented := header.FragmentedPattern(h.Subtype); fragmented {
		if hm.fragConfig().mode == fragmentNever {
			hm.l.Debug("dropping fragmented handshake, handshakes.fragment is never", "from", via)
			return
		}
		hm.handleFragment(via, packet, h)
		return
	}
	hm.handleMessage(via, packet, h, inboundInfo{validated: via.IsRelayed, received: len(packet)})
}

// newOutbound builds an outboundMessage for msg, transparently enabling fragmentation when required.
func (hm *HandshakeManager) newOutbound(msg []byte, localIndex uint32, returnPath func([]byte) error, peerFragments bool) (*outboundMessage, error) {
	o := &outboundMessage{
		msg:              msg,
		sendOnReturnPath: returnPath,
	}
	if hm.shouldFragment(len(msg), peerFragments) {
		if err := o.useFragments(localIndex); err != nil {
			return nil, err
		}
	}
	return o, nil
}

// sendOutboundTo sends hh's outbound message via send.
func (hm *HandshakeManager) sendOutboundTo(hh *HandshakeHostInfo, send func([]byte) error) error {
	now, later, err := hh.outbound.packets()
	if err != nil {
		return err
	}
	return hm.sendFragmented(now, later, send, hh.repairOwner())
}

// sendOutboundBroadcast sends hh's outbound message to all known remotes (reporting each result
// to onRemote) and starts relays for vpnIp.
func (hm *HandshakeManager) sendOutboundBroadcast(hh *HandshakeHostInfo, vpnIp netip.Addr, onRemote func(addr netip.AddrPort, err error)) error {
	now, later, err := hh.outbound.packets()
	if err != nil {
		return err
	}
	hh.hostinfo.remotes.ForEach(hm.mainHostMap.GetPreferredRanges(), func(addr netip.AddrPort, _ bool) {
		err := hm.sendFragmented(now, later, func(p []byte) error {
			return hm.outside.WriteTo(p, addr)
		}, hh.repairOwner())
		onRemote(addr, err)
	})
	hm.f.relayManager.StartRelays(hm.f, vpnIp, hh, now, later)
	return nil
}

// transmitResponse sends a responder's handshake message, transparently fragmenting it and
// falling back to a cookie reply if the response would exceed the amplification budget.
// When withRepair is false, fragmented messages are sent with K data symbols and no delayed
// FEC repair (used for confirmation messages whose follow-ups are scheduled separately).
func (hm *HandshakeManager) transmitResponse(via ViaSender, msg []byte, hostinfo *HostInfo, send func([]byte) error, in inboundInfo, withRepair bool) (cookieSent bool, err error) {
	now, later := [][]byte{msg}, [][]byte(nil)
	if hm.shouldFragment(len(msg), in.fragmented) {
		if withRepair {
			now, later, err = fragmentResponse(msg, hostinfo, in.budget())
		} else {
			now, err = fragmentSingleResponse(msg, hostinfo)
		}
		if errors.Is(err, errOverBudget) {
			subtype := header.MessageSubType(msg[1])
			fragmented, _ := header.FragmentedSubtype(subtype)
			key, _ := fragKeyFor(via, hostinfo.remoteIndexId)
			hm.sendCookie(via, fragmented, hostinfo.remoteIndexId, key, in.received, time.Now())
			return true, nil
		}
		if err != nil {
			return false, err
		}
	}
	return false, hm.sendFragmented(now, later, send, responseRepairOwner(hostinfo))
}

// fragmentMode says when this node sends its own handshake messages as fragments. It reassembles fragments from others
// unless the mode is never.
type fragmentMode int

const (
	// fragmentAuto fragments a message too big for one packet, and answers a fragmented msg1 in fragments.
	fragmentAuto fragmentMode = iota
	// fragmentAlways fragments every handshake message.
	fragmentAlways
	// fragmentNever sends every message as one packet, as big as it is, relying on IP fragmentation, and drops
	// fragments from others unread, as a node without fragment support does.
	fragmentNever
)

func (m fragmentMode) String() string {
	switch m {
	case fragmentAlways:
		return "always"
	case fragmentNever:
		return "never"
	default:
		return "auto"
	}
}

// fragmentConfig is the handshakes.fragment settings.
type fragmentConfig struct {
	mode        fragmentMode
	repairDelay time.Duration
}

// fragmentConfigFrom reads the fragment settings. handshakes.repair_delay, when unset, follows tryInterval, the retry
// interval in effect.
func fragmentConfigFrom(c *config.C, tryInterval time.Duration) (fragmentConfig, error) {
	cfg := fragmentConfig{repairDelay: c.GetDuration("handshakes.repair_delay", tryInterval/repairDelayDivisor)}
	switch s := c.GetString("handshakes.fragment", "auto"); s {
	case "auto":
		cfg.mode = fragmentAuto
	case "always":
		cfg.mode = fragmentAlways
	case "never":
		cfg.mode = fragmentNever
	default:
		return cfg, fmt.Errorf("handshakes.fragment must be auto, always or never, not %q", s)
	}
	if cfg.repairDelay < 0 {
		return cfg, fmt.Errorf("handshakes.repair_delay must not be negative")
	}
	return cfg, nil
}

// checkCurve refuses fragment settings a node with a certificate on curve could not handshake with.
func (cfg fragmentConfig) checkCurve(curve cert.Curve) error {
	if cfg.mode == fragmentNever && handshake.CurveRequiresFragmentation(curve) {
		return fmt.Errorf("handshakes.fragment can not be never with a %s certificate, its handshake messages do not fit one packet", curve)
	}
	return nil
}

// fragConfig returns the fragment settings in effect.
func (hm *HandshakeManager) fragConfig() *fragmentConfig {
	return hm.frag.Load()
}

// reloadFragment applies changed fragment settings to the next message sent.
func (hm *HandshakeManager) reloadFragment(c *config.C, r *config.Reload) {
	if !c.HasChanged("handshakes.fragment") && !c.HasChanged("handshakes.repair_delay") {
		return
	}
	// handshakes.try_interval does not reload, so the default repair delay follows the one in effect.
	cfg, err := fragmentConfigFrom(c, hm.config.tryInterval)
	if err == nil {
		// A reload never changes the certificate's curve.
		cs := hm.f.pki.getCertState()
		if cred := cs.GetCredential(cs.DefaultVersion()); cred != nil {
			err = cfg.checkCurve(cred.Cert.Curve())
		}
	}
	if err != nil {
		hm.l.Error("Failed to reload handshake fragment settings, keeping the previous ones", "error", err)
		r.Failed()
		return
	}
	old := hm.fragConfig()
	hm.frag.Store(&cfg)
	hm.l.Info("Handshake fragment settings changed",
		"fragment", cfg.mode.String(), "oldFragment", old.mode.String(),
		"repairDelay", cfg.repairDelay, "oldRepairDelay", old.repairDelay,
	)
}

// shouldFragment decides whether a handshake message goes as fragments: always or never as configured, and otherwise
// when it does not fit one packet or answers a message that came as fragments, whose sender can reassemble them. A
// message to a peer that can not reassemble goes as fragments anyway when it does not fit, since a packet that size
// would need IP fragmentation, which too many paths drop.
func (hm *HandshakeManager) shouldFragment(msgLen int, answeringFragments bool) bool {
	switch hm.fragConfig().mode {
	case fragmentAlways:
		return true
	case fragmentNever:
		return false
	default:
		return answeringFragments || msgLen > fragment.MaxPacketLen
	}
}

// fragTableConfig bounds the responder's reassembly of msg1 fragments from senders that have not authenticated yet.
var fragTableConfig = fragment.TableConfig{
	MaxBytes:     4 << 20,
	MaxEntries:   1024,
	MaxPerSource: 32,
	TTL:          3 * time.Second,
}

// fragSlot reassembles one incoming fragmented continuation message (msg2 for an initiator, msg3 for a responder).
type fragSlot struct {
	fragID uint32
	msgLen uint16
	a      *fragment.Assembly
}

// slotFor returns the assembly collecting fragments with fh's FragID, starting one if there is none. A peer
// never changes its FragID or MsgLen, so a fragment whose MsgLen disagrees with its slot starts that slot over.
// When every slot is taken, the one holding the fewest symbols is replaced.
func (hh *HandshakeHostInfo) slotFor(fh fragment.Header) *fragment.Assembly {
	victim := -1
	for i := range hh.fragSlots {
		s := &hh.fragSlots[i]
		if s.a != nil && s.fragID == fh.FragID {
			if s.msgLen == fh.MsgLen {
				return s.a
			}
			victim = i
			break
		}
	}
	if victim < 0 {
		for i := range hh.fragSlots {
			if hh.fragSlots[i].a == nil {
				victim = i
				break
			}
		}
	}
	if victim < 0 {
		victim = 0
		for i := 1; i < len(hh.fragSlots); i++ {
			if hh.fragSlots[i].a.Stored() < hh.fragSlots[victim].a.Stored() {
				victim = i
			}
		}
	}

	a, err := fragment.NewAssembly(fh)
	if err != nil {
		return nil
	}
	hh.fragSlots[victim] = fragSlot{fragID: fh.FragID, msgLen: fh.MsgLen, a: a}
	return a
}

// dropSlot releases the slot holding a.
func (hh *HandshakeHostInfo) dropSlot(a *fragment.Assembly) {
	for i := range hh.fragSlots {
		if hh.fragSlots[i].a == a {
			hh.fragSlots[i] = fragSlot{}
		}
	}
}

// fragKey identifies one msg1 being reassembled.
type fragKey struct {
	addr   netip.AddrPort
	relay  uint32
	fragID uint32
}

// fragSource groups msg1 reassemblies for the per-source quota: an IPv4 /32, an IPv6 /64, or one relay channel, and
// for a sender that showed a cookie, its own address and port.
type fragSource struct {
	prefix netip.Prefix
	addr   netip.AddrPort
	relay  uint32
}

func fragKeyFor(via ViaSender, fragID uint32) (fragKey, fragSource) {
	if via.IsRelayed {
		return fragKey{relay: via.relay.LocalIndex, fragID: fragID},
			fragSource{relay: via.relay.LocalIndex}
	}
	addr := via.UdpAddr.Addr().Unmap()
	bits := 64
	if addr.Is4() {
		bits = 32
	}
	prefix, _ := addr.Prefix(bits)
	return fragKey{addr: via.UdpAddr, fragID: fragID}, fragSource{prefix: prefix}
}

// reassembled turns a decoded message into the packet the handshake Machine expects, unfragmented: the header of one
// of its fragments, less the fragmented flag, in the header.Len bytes left for it in front of the message.
func reassembled(h *header.H, pkt []byte) []byte {
	// Only a fragmented subtype reaches here.
	pattern, _ := header.FragmentedPattern(h.Subtype)
	return header.Encode(pkt, header.Version, header.Handshake, pattern, h.RemoteIndex, h.MessageCounter)[:len(pkt)]
}

// useFragments sets the message to be sent as fragments from now on, with localIndex, the sender's, as their FragID.
func (o *outboundMessage) useFragments(localIndex uint32) error {
	s, err := fragment.NewSender(o.msg, localIndex)
	if err != nil {
		return err
	}
	o.sender = s
	return nil
}

// relayEstablished sends the pending handshake with target through a relay that just came up, rather than leaving it
// for the next retry, which may be a retry interval or more away. A relay is often still being set up when a handshake's
// first attempt goes out, and re-requested on every attempt after the tunnel to the peer closes.
// send sends a packet through the relay, whose vpn address is relayAddr.
func (hm *HandshakeManager) relayEstablished(target, relayAddr netip.Addr, send func([]byte) error) {
	hh := hm.queryVpnIp(target)
	if hh == nil {
		return
	}
	hh.Lock()
	defer hh.Unlock()
	// Only a first message is sent by a path the peer has not answered on.
	firstMessage := hh.firstMessage()
	if hm.queryVpnIp(target) != hh || firstMessage == nil {
		return
	}
	now, later, err := firstMessage.packets()
	if err != nil {
		return
	}
	hh.hostinfo.logger(hm.l).Info("Send handshake via new relay", "relay", relayAddr)
	if err := hm.sendFragmented(now, later, send, hh.repairOwner()); err != nil {
		hh.hostinfo.logger(hm.l).Debug("Failed to send handshake via new relay", "relay", relayAddr, "error", err)
	}
}

// handleFragment takes a fragment of a handshake message, or a cookie reply, and handles the message the fragment
// completes, if it does.
func (hm *HandshakeManager) handleFragment(via ViaSender, packet []byte, h *header.H) {
	if msg, in, ok := hm.reassemble(via, packet, h); ok {
		hm.handleMessage(via, msg, h, in)
	}
}

// reassemble takes a fragment of a handshake message, or a cookie reply. When the fragment completes its message it
// returns the message, as the packet it would have been unfragmented, and how it arrived. Everything else is dealt
// with here: a cookie, a repeat of a msg1 already answered, a fragment that has to wait for more.
func (hm *HandshakeManager) reassemble(via ViaSender, packet []byte, h *header.H) (msg []byte, in inboundInfo, ok bool) {
	if h.MessageCounter == fragCookieCounter {
		hm.handleCookie(via, packet, h)
		return nil, in, false
	}

	fh, sym, err := fragment.Parse(packet[header.Len:])
	if err != nil {
		hm.l.Debug("dropping malformed handshake fragment", "from", via, "error", err)
		return nil, in, false
	}

	switch h.MessageCounter {
	case 1:
		now := time.Now()
		key, src := fragKeyFor(via, fh.FragID)
		if hm.answerRepeat(via, key, fh, sym, len(packet), now) {
			return nil, in, false
		}
		validated := via.IsRelayed || (fh.HasCookie() && hm.cookies.valid(key, fh.Cookie, now))
		if validated && !via.IsRelayed {
			// A cookie proves the address, so it counts against a quota of its own: whatever the rest of its prefix
			// sends, real or spoofed, can not crowd it out.
			src = fragSource{addr: via.UdpAddr}
		}
		if hm.fragTable.Load() >= fragCookieLoad && !validated {
			hm.sendCookie(via, h.Subtype, fh.FragID, key, len(packet), now)
			return nil, in, false
		}
		res, err := hm.fragTable.Add(key, src, now, fh, sym)
		if errors.Is(err, fragment.ErrSourceQuota) && !validated {
			// The prefix is full, which anyone sharing it can arrange with a few fragments. Ask for a cookie, as under
			// load, rather than turn every handshake from the prefix away.
			hm.sendCookie(via, h.Subtype, fh.FragID, key, len(packet), now)
			return nil, in, false
		}
		if err != nil {
			hm.l.Debug("dropping handshake fragment", "from", via, "error", err)
			return nil, in, false
		}
		if res == nil {
			return nil, in, false
		}
		// Fragments of this msg1 that follow find the tunnel it makes, answerRepeat. That holds for this path's next
		// fragment because a path's packets are read in order by one reader, and the caller has beginHandshake make
		// the tunnel before it reads another. Were it not so, a fragment would only start a second reassembly, which
		// ends in a cached response as an unfragmented repeat does.
		in = inboundInfo{fragmented: true, validated: validated, received: res.Received}
		return reassembled(h, res.Packet), in, true

	default:
		// Any later message is for the handshake pending under its index.
		if hh := hm.queryIndex(h.RemoteIndex); hh != nil {
			msg, ok = hm.collectFragment(via, hh, h, fh, sym)
			return msg, inboundInfo{fragmented: true}, ok
		}
		// A completed responder may receive fragments of a repeated msg3 if msg4 was lost.
		if h.MessageCounter == 3 {
			hm.answerRepeatContinuation(via, h, fh, sym, time.Now())
		}
		return nil, in, false
	}
}

// confirmCooldown returns how long a responder suppresses fragmented msg3 repeats
// after sending msg4, covering trailing repair fragments from the same burst without
// blocking a retry at tryInterval.
func (hm *HandshakeManager) confirmCooldown() time.Duration {
	tryInterval := hm.config.tryInterval
	delay := hm.fragConfig().repairDelay
	if tryInterval <= 0 {
		return 2 * delay
	}
	cooldown := max(2*delay, tryInterval/2)
	if cap := tryInterval * 3 / 4; cooldown > cap {
		cooldown = cap
	}
	return cooldown
}

// answerRepeatContinuation handles a fragment of a repeated msg3 for a responder tunnel
// that already completed. Matching fragments are suppressed during the cooldown window
// after msg4 was last sent (so trailing repair from the same burst draws nothing); once
// the cooldown elapses, any single matching fragment resends cached msg4 once, even if
// other fragments of that retry were lost.
func (hm *HandshakeManager) answerRepeatContinuation(via ViaSender, h *header.H, fh fragment.Header, sym []byte, now time.Time) {
	hostinfo := hm.mainHostMap.QueryIndex(h.RemoteIndex)
	if hostinfo == nil || hostinfo.remoteIndexId != fh.FragID {
		return
	}
	msg3 := hostinfo.HandshakePacket[handshakePacketMsg3]
	msg4 := hostinfo.HandshakePacket[handshakePacketMsg4]
	if msg3 == nil || msg4 == nil || hostinfo.ConnectionState == nil || hostinfo.ConnectionState.heardFromPeer(handshakeStage(msg4)) {
		return
	}
	cooldown := hm.confirmCooldown()
	nowNs := now.UnixNano()
	last := hostinfo.lastConfirmSentAt.Load()
	if elapsed := nowNs - last; elapsed >= 0 && elapsed < int64(cooldown) {
		return
	}
	if !via.IsRelayed && !hm.lightHouse.GetRemoteAllowList().AllowAll(hostinfo.vpnAddrs, via.UdpAddr.Addr()) {
		hm.f.l.Debug("lighthouse.remote_allow_list denied incoming handshake",
			"vpnAddrs", hostinfo.vpnAddrs, "from", via)
		return
	}
	if !fragment.Matches(msg3, fh, sym) {
		return
	}
	if !hostinfo.lastConfirmSentAt.CompareAndSwap(last, nowNs) {
		return
	}
	hm.sendResponse(via, msg4, hostinfo, true, inboundInfo{validated: true}, false)
}

// answerRepeat takes a msg1 fragment of a handshake this node already answered as responder: one matching the msg1
// cached on the tunnel it made, found by its FragID, the initiator's index. Such fragments are never reassembled. They
// are counted per path, and every K of them, a whole copy's worth, resend the cached response on that path, as an
// unfragmented repeat of msg1 does. A copy sends K plus its repair fragments, and the repair beyond K counts toward the
// next answer, so about repair of every K retries are answered twice, never one fewer than once. It returns false for
// a fragment of any other message, which goes on to be reassembled.
func (hm *HandshakeManager) answerRepeat(via ViaSender, key fragKey, fh fragment.Header, sym []byte, received int, now time.Time) bool {
	hostinfo := hm.answeredMsg1(fh, sym)
	if hostinfo == nil {
		return false
	}
	l, err := fh.Layout()
	if err != nil {
		return false
	}
	got, answer := hm.fragTable.Repeat(key, now, received, l.K)
	if !answer {
		return true
	}
	validated := via.IsRelayed || (fh.HasCookie() && hm.cookies.valid(key, fh.Cookie, now))
	hm.answerAlreadySeen(via, hostinfo, inboundInfo{fragmented: true, validated: validated, received: got})
	return true
}

// answeredMsg1 returns the responder HostInfo whose msg1 a fragment is part of (either a live tunnel or a
// pending responder waiting for its follow-up message), matched by FragID and symbol content.
func (hm *HandshakeManager) answeredMsg1(fh fragment.Header, sym []byte) *HostInfo {
	answered := func(hostinfo *HostInfo) bool {
		return hostinfo != nil && hostinfo.HandshakePacket[handshakePacketMsg2] != nil &&
			fragment.Matches(hostinfo.HandshakePacket[handshakePacketMsg1], fh, sym)
	}
	if hostinfo := hm.mainHostMap.QueryReverseIndex(fh.FragID); answered(hostinfo) {
		return hostinfo
	}
	hm.RLock()
	defer hm.RUnlock()
	for _, hh := range hm.indexes {
		if !hh.machine.Initiator() && hh.hostinfo.remoteIndexId == fh.FragID && answered(hh.hostinfo) {
			return hh.hostinfo
		}
	}
	return nil
}

// collectFragment collects fragments of the message a pending handshake reads next and returns the first to complete:
// for an initiator's attempt msg2, one slot per responder FragID, and for a responder waiting on it msg3, from its one initiator.
func (hm *HandshakeManager) collectFragment(via ViaSender, hh *HandshakeHostInfo, h *header.H, fh fragment.Header, sym []byte) ([]byte, bool) {
	hh.Lock()
	defer hh.Unlock()
	if cur := hm.queryIndex(hh.hostinfo.localIndexId); cur != hh {
		return nil, false
	}
	if hh.machine == nil {
		return nil, false
	}
	if !hh.machine.Initiator() && fh.FragID != hh.hostinfo.remoteIndexId {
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
		hm.l.Debug("failed to decode handshake fragments", "from", via, "error", err)
		return nil, false
	}
	return reassembled(h, pkt), true
}

// repairOwner is the hostinfo of the handshake a send's delayed repair fragments belong to. They are sent only if,
// when due, the hostinfo is still pending under its index or, when pendingOnly is false, is the tunnel under that
// index in the main hostmap.
//
// The repair of an initiator's message is pendingOnly and has message set. It is sent only while that message is
// still the handshake's outbound message, see outboundMessage, and not after the handshake completes, though Complete
// moves the same hostinfo to the main hostmap. The msg2 repair of a responder waiting for msg3, which proves msg2
// arrived, is pendingOnly too. Any other responder's msg2 repair is wanted after its tunnel is up, which for IX is
// before msg2 is sent; see responseRepairOwner.
type repairOwner struct {
	hostinfo    *HostInfo
	pendingOnly bool
	message     *outboundMessage
}

// repairWanted reports whether o is still current. An owner without a hostinfo always is. Nothing is wanted once the
// manager has stopped.
func (hm *HandshakeManager) repairWanted(o repairOwner) bool {
	if hm.stopped.Load() {
		return false
	}
	if o.hostinfo == nil {
		return true
	}
	if o.message != nil && o.message.replaced.Load() {
		return false
	}
	if hh := hm.queryIndex(o.hostinfo.localIndexId); hh != nil && hh.hostinfo == o.hostinfo {
		return true
	}
	return !o.pendingOnly && hm.mainHostMap.QueryIndex(o.hostinfo.localIndexId) == o.hostinfo
}

// sendFragmented sends packets to a peer: now immediately and later after the repair delay, if owner is still current
// then, and counts them in the message metrics as they go out. It returns the first error from the immediate sends;
// errors from delayed sends are only logged.
func (hm *HandshakeManager) sendFragmented(now, later [][]byte, send func([]byte) error, owner repairOwner) error {
	hm.countSent(now)
	var first error
	for _, p := range now {
		if err := send(p); err != nil && first == nil {
			first = err
		}
	}
	switch delay := hm.fragConfig().repairDelay; {
	case len(later) == 0:
		// do nothing
	case delay <= 0:
		hm.sendRepair(later, send)
	default:
		time.AfterFunc(delay, func() {
			if hm.repairWanted(owner) {
				hm.sendRepair(later, send)
			}
		})
	}
	return first
}

// confirmWanted reports whether a responder's delayed final handshake message (e.g., msg4
// of ix_hybrid) is still useful: the manager is running, hostinfo is still the current tunnel
// for its index in mainHostMap, and nothing from the initiator has decrypted on it beyond
// handshakeMessages.
func (hm *HandshakeManager) confirmWanted(hostinfo *HostInfo, handshakeMessages uint64) bool {
	if hm.stopped.Load() {
		return false
	}
	if hm.mainHostMap.QueryIndex(hostinfo.localIndexId) != hostinfo {
		return false
	}
	cs := hostinfo.ConnectionState
	return cs != nil && !cs.heardFromPeer(handshakeMessages)
}

// scheduleConfirmFollowups sends two spaced follow-up copies of a responder's final
// confirmation message (e.g., msg4 of ix_hybrid) at repair_delay and 3*repair_delay
// (10ms and 30ms by default). Later copies are skipped if the tunnel is no longer current for
// its index in mainHostMap, if anything from the initiator has already decrypted on it, or if
// the manager has stopped. When repair_delay <= 0, both follow-ups go out immediately.
func (hm *HandshakeManager) scheduleConfirmFollowups(via ViaSender, msg []byte, hostinfo *HostInfo, handshakeMessages uint64) {
	send, err := hm.sendTo(via)
	if err != nil {
		return
	}
	nextPkts := func() [][]byte {
		if hm.shouldFragment(len(msg), false) {
			pkts, err := fragmentSingleResponse(msg, hostinfo)
			if err != nil {
				return nil
			}
			return pkts
		}
		return [][]byte{msg}
	}

	delay := hm.fragConfig().repairDelay
	if delay <= 0 {
		hm.sendRepair(nextPkts(), send)
		hm.sendRepair(nextPkts(), send)
		return
	}
	time.AfterFunc(delay, func() {
		if !hm.confirmWanted(hostinfo, handshakeMessages) {
			return
		}
		hm.sendRepair(nextPkts(), send)
		time.AfterFunc(2*delay, func() {
			if hm.confirmWanted(hostinfo, handshakeMessages) {
				hm.sendRepair(nextPkts(), send)
			}
		})
	})
}

// sendRepair sends and counts repair fragments; errors are only logged.
func (hm *HandshakeManager) sendRepair(later [][]byte, send func([]byte) error) {
	hm.countSent(later)
	for _, p := range later {
		if err := send(p); err != nil {
			hm.l.Debug("Failed to send handshake repair fragment", "error", err)
		}
	}
}

// countSent counts handshake packets sent, by the subtype in their header; every packet of one send has the same.
func (hm *HandshakeManager) countSent(pkts [][]byte) {
	if len(pkts) > 0 {
		hm.messageMetrics.Tx(header.Handshake, header.MessageSubType(pkts[0][1]), int64(len(pkts)))
	}
}

// inboundInfo describes how an incoming handshake message arrived, for fragment transport and amplification budgeting.
type inboundInfo struct {
	fragmented bool // it came as fragments, so its sender reassembles them
	validated  bool // it came by a relay, or with a valid cookie, so its address is known to receive
	received   int  // the bytes it took, which bound the answer to an address not validated
}

// budget is how many bytes may answer an incoming message before its address is validated: -1 for a validated
// address, and fragAmplification times received otherwise.
func (in inboundInfo) budget() int {
	if in.validated {
		return -1
	}
	return fragAmplification * in.received
}

// errOverBudget is a response bigger than its amplification budget allows.
var errOverBudget = errors.New("handshake response exceeds the amplification budget")

// fragmentResponse builds the responder's msg2 as fragments, now to send immediately and later after the repair delay,
// each call offering symbols the hostinfo has not sent before, so an initiator still holding some from an earlier send
// completes sooner. budget bounds the bytes sent before the address is validated, -1 for none; a response that does
// not fit it at all returns errOverBudget.
func fragmentResponse(msg []byte, hostinfo *HostInfo, budget int) (now, later [][]byte, err error) {
	s, err := fragment.NewSender(msg, hostinfo.localIndexId)
	if err != nil {
		return nil, nil, err
	}

	l := s.Layout()
	repair := fragment.DefaultRepair(l.K)
	if budget >= 0 {
		pktLen := header.Len + fragment.HeaderLen + l.SymbolSize
		packets := budget / pktLen
		if packets < l.K {
			return nil, nil, errOverBudget
		}
		repair = min(repair, packets-l.K)
	}

	n := uint32(l.K + repair)
	s.SetNext(int(hostinfo.handshakeNextSymbol.Add(n) - n))
	return s.Attempt(repair)
}

// fragmentSingleResponse builds one fragmented copy of msg with no FEC repair symbols,
// advancing hostinfo.handshakeNextSymbol by K. Used for confirmation responses (e.g., msg4)
// whose follow-ups are scheduled explicitly and gated on confirmWanted.
func fragmentSingleResponse(msg []byte, hostinfo *HostInfo) ([][]byte, error) {
	s, err := fragment.NewSender(msg, hostinfo.localIndexId)
	if err != nil {
		return nil, err
	}
	k := uint32(s.Layout().K)
	s.SetNext(int(hostinfo.handshakeNextSymbol.Add(k) - k))
	now, _, err := s.Attempt(0)
	return now, err
}

// A responder stops keeping state for senders that have not shown they receive at their address while its msg1 table
// is under load, and before sending one more than its amplification budget allows. It answers with a cookie reply and
// keeps nothing; the initiator resends msg1 as fragments with the cookie attached. This is WireGuard's under-load
// cookie, QUIC's Retry and SCTP's state cookie: one extra round trip, only when needed.
const (
	// fragCookieLoad is the table load above which msg1 fragments need a cookie.
	fragCookieLoad = 0.5

	// fragCookieCounter marks a cookie reply in the header's message counter. Handshake messages count from 1.
	fragCookieCounter = 0

	// fragCookieRotate is how often the cookie secret changes. A cookie stays valid for between one and two rotations.
	fragCookieRotate = 2 * time.Minute

	fragCookieReplyLen = header.Len + fragment.CookieLen
)

// fragCookies mints and checks cookies: an HMAC-SHA-512 over the sender's address (or relay channel) and FragID under
// a rotating secret, with the previous secret still accepted.
type fragCookies struct {
	sync.Mutex
	secrets   [2][64]byte
	rotatedAt time.Time
}

func newFragCookies(now time.Time) *fragCookies {
	c := &fragCookies{rotatedAt: now}
	_, _ = rand.Read(c.secrets[0][:])
	_, _ = rand.Read(c.secrets[1][:])
	return c
}

func (c *fragCookies) rotate(now time.Time) {
	if now.Sub(c.rotatedAt) < fragCookieRotate {
		return
	}
	c.secrets[1] = c.secrets[0]
	_, _ = rand.Read(c.secrets[0][:])
	c.rotatedAt = now
}

func cookieMAC(secret []byte, key fragKey) fragment.Cookie {
	mac := hmac.New(sha512.New, secret)
	addr := key.addr.Addr().As16()
	mac.Write(addr[:])
	var b [10]byte
	binary.BigEndian.PutUint16(b[0:], key.addr.Port())
	binary.BigEndian.PutUint32(b[2:], key.relay)
	binary.BigEndian.PutUint32(b[6:], key.fragID)
	mac.Write(b[:])
	var c fragment.Cookie
	copy(c[:], mac.Sum(nil))
	return c
}

// tick rotates the secret when it is due, so cookies expire on time however rarely they are made or checked.
func (c *fragCookies) tick(now time.Time) {
	c.Lock()
	defer c.Unlock()
	c.rotate(now)
}

func (c *fragCookies) make(key fragKey, now time.Time) fragment.Cookie {
	c.Lock()
	defer c.Unlock()
	c.rotate(now)
	return cookieMAC(c.secrets[0][:], key)
}

func (c *fragCookies) valid(key fragKey, cookie fragment.Cookie, now time.Time) bool {
	c.Lock()
	defer c.Unlock()
	c.rotate(now)
	for _, s := range c.secrets {
		want := cookieMAC(s[:], key)
		if hmac.Equal(want[:], cookie[:]) {
			return true
		}
	}
	return false
}

// sendCookie answers a msg1 with a cookie reply of the fragmented subtype given, naming the initiator by fragID. The
// reply is never larger than what triggered it, so it reflects nothing and needs no rate limit.
func (hm *HandshakeManager) sendCookie(via ViaSender, subtype header.MessageSubType, fragID uint32, key fragKey, received int, now time.Time) {
	if received < fragCookieReplyLen {
		return
	}
	send, err := hm.sendTo(via)
	if err != nil {
		hm.l.Debug("Failed to send handshake cookie", "to", via, "error", err)
		return
	}
	c := hm.cookies.make(key, now)
	reply := make([]byte, header.Len, fragCookieReplyLen)
	header.Encode(reply, header.Version, header.Handshake, subtype, fragID, fragCookieCounter)
	reply = append(reply, c[:]...)
	hm.messageMetrics.Tx(header.Handshake, subtype, 1)
	if err := send(reply); err != nil {
		hm.l.Debug("Failed to send handshake cookie", "to", via, "error", err)
	}
}

// handleCookie attaches a responder's cookie to the attempt it names, switching msg1 to fragments if it was a single
// packet, since only a fragment carries a cookie. When the reply came from an address the last attempt was sent to, or
// through a relay, it resends right away, at most once per retry interval, rather than waiting for the next attempt.
// A reply from anywhere else only sets the cookie: anyone who knows the attempt's index can forge one, and an immediate
// resend to its source would aim the whole msg1 at whatever address it claims.
func (hm *HandshakeManager) handleCookie(via ViaSender, packet []byte, h *header.H) {
	if len(packet) != fragCookieReplyLen {
		return
	}
	hh := hm.queryIndex(h.RemoteIndex)
	if hh == nil {
		return
	}
	hh.Lock()
	defer hh.Unlock()
	// A cookie is only requested for a first message, before the responder does any work for its sender.
	firstMessage := hh.firstMessage()
	if hm.queryIndex(hh.hostinfo.localIndexId) != hh || firstMessage == nil {
		return
	}
	if firstMessage.sender == nil {
		if err := firstMessage.useFragments(hh.hostinfo.localIndexId); err != nil {
			hm.l.Debug("Failed to fragment handshake for a cookie", "to", via, "error", err)
			return
		}
	}
	var c fragment.Cookie
	copy(c[:], packet[header.Len:])
	firstMessage.sender.SetCookie(c)

	if !via.IsRelayed && !slices.Contains(hh.lastRemotes, via.UdpAddr) {
		return
	}
	now := time.Now()
	if now.Sub(hh.cookieResendAt) < hm.config.tryInterval {
		return
	}
	hh.cookieResendAt = now
	pkts, later, err := firstMessage.packets()
	if err != nil {
		return
	}
	send, err := hm.sendTo(via)
	if err != nil {
		hm.l.Debug("Failed to resend handshake with cookie", "to", via, "error", err)
		return
	}
	if err := hm.sendFragmented(pkts, later, send, hh.repairOwner()); err != nil {
		hm.l.Debug("Failed to resend handshake with cookie", "to", via, "error", err)
	}
}

// sendTo returns a function sending a packet back the way via came: directly, or through the relay it arrived on. It
// fails when via claims a relay it does not name, so a caller that gets a function may also use via's relay.
func (hm *HandshakeManager) sendTo(via ViaSender) (func([]byte) error, error) {
	f := hm.f
	if !via.IsRelayed {
		return func(p []byte) error {
			return f.outside.WriteTo(p, via.UdpAddr)
		}, nil
	}
	if via.relay == nil {
		return nil, errors.New("both addr and via.relay are nil")
	}
	return func(p []byte) error {
		f.sendHandshakeVia(via.relayHI, via.relay, p)
		return nil
	}, nil
}

// sendHandshakeVia sends a handshake packet through a relay, with buffers sized for the packet rather than the mtu:
// an unfragmented handshake message may be bigger than one.
func (f *Interface) sendHandshakeVia(via *HostInfo, relay *Relay, p []byte) {
	out := make([]byte, header.Len+len(p)+via.ConnectionState.eKey.Overhead())
	f.SendVia(via, relay, p, make([]byte, 12), out, false, 0)
}
