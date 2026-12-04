package nebula

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/binary"
	"errors"
	"log/slog"
	"net/netip"
	"slices"
	"sync"
	"sync/atomic"
	"time"

	"github.com/rcrowley/go-metrics"
	"github.com/slackhq/nebula/cert"
	"github.com/slackhq/nebula/handshake"
	"github.com/slackhq/nebula/handshake/fragment"
	"github.com/slackhq/nebula/header"
	"github.com/slackhq/nebula/ratelimit"
	"github.com/slackhq/nebula/udp"
)

const (
	DefaultHandshakeTryInterval   = time.Millisecond * 100
	DefaultHandshakeRetries       = 10
	DefaultHandshakeTriggerBuffer = 64

	// maxCachedPackets is how many unsent packets we'll buffer per pending
	// handshake before dropping further ones.
	maxCachedPackets = 100

	// HandshakePacket map keys, for the two messages stored on a responder's hostinfo. They are used to detect a
	// repeated first message and to resend the same reply to it:
	//   stage 0 = the initiator's first message, as the responder received it, stripped of header
	//   stage 2 = the responder's reply
	// An initiator's hostinfo stores neither. The message an initiator may resend is in HandshakeHostInfo.outbound.
	handshakePacketStage0 uint8 = 0
	handshakePacketStage2 uint8 = 2
)

var (
	defaultHandshakeConfig = HandshakeConfig{
		tryInterval:   DefaultHandshakeTryInterval,
		retries:       DefaultHandshakeRetries,
		triggerBuffer: DefaultHandshakeTriggerBuffer,
		fragment:      fragmentConfig{repairDelay: DefaultHandshakeTryInterval / repairDelayDivisor},
	}
)

type HandshakeConfig struct {
	tryInterval   time.Duration
	retries       int64
	triggerBuffer int
	fragment      fragmentConfig

	messageMetrics *MessageMetrics
}

type HandshakeManager struct {
	// Mutex for interacting with the vpnIps and indexes maps.
	// Lock order is hostmap, then this lock, then the lighthouse, then a RemoteList.
	sync.RWMutex

	vpnIps  map[netip.Addr]*HandshakeHostInfo
	indexes map[uint32]*HandshakeHostInfo
	// attempts numbers the outbound handshake attempts, see outboundRetry.
	attempts uint64

	mainHostMap               *HostMap
	lightHouse                *LightHouse
	outside                   udp.Conn
	config                    HandshakeConfig
	OutboundHandshakeTimer    *LockingTimerWheel[outboundRetry]
	messageMetrics            *MessageMetrics
	metricInitiated           metrics.Counter
	metricTimedOut            metrics.Counter
	metricRejectedBlocklisted metrics.Counter
	ecmpGateways              *ecmpGateways
	f                         *Interface
	l                         *slog.Logger

	// can be used to trigger outbound handshake for the given vpnIp
	trigger chan netip.Addr

	// frag holds the fragment settings, swapped on reload.
	frag atomic.Pointer[fragmentConfig]
	// stopped is set when Run returns; repairWanted sends nothing once it is.
	stopped atomic.Bool
	// fragTable reassembles msg1 fragments from senders not yet authenticated, and cookies ask senders to validate
	// their address under load or before a big answer.
	fragTable *fragment.Table[fragKey, fragSource]
	cookies   *fragCookies

	// curveLimiter rate limits the log of msg1s for the curve this node does not have.
	curveLimiter *ratelimit.Limiter
}

type HandshakeHostInfo struct {
	sync.Mutex

	startTime                 time.Time        // Time that we first started trying with this handshake
	attempt                   uint64           // Which outbound attempt this is, fixed when it starts; 0 for a responder
	initiatingVersionOverride cert.Version     // Should we use a non-default cert version for this handshake?
	counter                   int64            // How many times the outbound message has been tried
	lastRemotes               []netip.AddrPort // Remotes that we sent to during the previous attempt
	lastRelays                []netip.Addr     // Relays we attempted to use during the previous attempt
	packetStore               []*cachedPacket  // A set of packets to be transmitted once the handshake completes

	hostinfo *HostInfo
	// machine is the handshake state machine. It is attached before the entry is in hm.indexes and never replaced, so
	// whoever finds the entry there can ask it which side this is without hh's lock. Every other use needs the lock.
	machine *handshake.Machine

	// outbound is the last message an initiator sent, and the one resent on each retry. It is nil until the first
	// message is built.
	outbound *outboundMessage
	// confirming is set on an initiator that finished the handshake by sending its last message rather than by
	// reading the peer's. Its tunnel is up and carries traffic, but nothing has shown that the message arrived. So
	// the handshake is kept, found by its index and no longer by the peer's address, and outbound is sent again
	// until a packet from the peer decrypts on the tunnel. See outboundMessage.
	confirming bool

	msg2           [fragMsg2Slots]msg2Slot // msg2 fragments being reassembled, per responder; an array, one slot is used nearly always
	cookieResendAt time.Time               // last resend prompted by a cookie reply
}

// outboundMessage is the last handshake message an initiator sent, kept so that it can be resent.
//
// All retries are on the initiator's side. Its latest message is resent, with a longer wait before each retry, until
// the peer's answer is read. A responder has no retry timer: it sends only in answer to a message it receives,
// repeats included. When an initiator writes a new message, that message replaces the previous one as the outbound
// message and the retry count starts over.
//
// For an initiator, a handshake ends when the answer to its last message is received. In a pattern that ends with
// the peer's message, as IX does, that answer is the peer's message. In a pattern that ends with the initiator's own
// message, as ix_hybrid does, the keys are available as soon as that message is written, so the tunnel is brought up
// then and is used for traffic at once. No handshake message acknowledges it, so the first packet from the peer that
// decrypts on the tunnel is taken as the answer. Until then the handshake is kept, with
// HandshakeHostInfo.confirming set, and the message is resent.
type outboundMessage struct {
	msg    []byte           // the message as one packet
	sender *fragment.Sender // the message as fragments, when it travels so
	// sendOnReturnPath sends a packet by the path the peer's last message arrived on, the only path known to work.
	// It is nil for a handshake's first message: no such path is known yet, so that message is sent to every
	// address and relay known for the peer.
	sendOnReturnPath func([]byte) error
	// replaced is set when a later message becomes the outbound message. A delayed repair of this message is
	// skipped once it is set.
	replaced atomic.Bool
}

// packets returns the packets of one attempt at the message: the single packet, or a fresh set of fragments, now
// to send at once and later after the repair delay.
func (o *outboundMessage) packets() (now, later [][]byte, err error) {
	if o.sender == nil {
		return [][]byte{o.msg}, nil, nil
	}
	return o.sender.Attempt(fragment.DefaultRepair(o.sender.Layout().K))
}

// firstMessage returns hh's outbound message if it is the handshake's first, the only one that is sent to addresses
// the peer has not answered from. It returns nil if no message is built yet or the outbound message is a later one.
func (hh *HandshakeHostInfo) firstMessage() *outboundMessage {
	if hh.outbound == nil || hh.outbound.sendOnReturnPath != nil {
		return nil
	}
	return hh.outbound
}

// repairOwner is the owner of the delayed repair for a send of hh's outbound message.
func (hh *HandshakeHostInfo) repairOwner() repairOwner {
	return repairOwner{hostinfo: hh.hostinfo, pendingOnly: true, message: hh.outbound}
}

func (hh *HandshakeHostInfo) cachePacket(l *slog.Logger, t header.MessageType, st header.MessageSubType, packet []byte, f packetCallback, m *cachedPacketMetrics) {
	if len(hh.packetStore) < maxCachedPackets {
		tempPacket := make([]byte, len(packet))
		copy(tempPacket, packet)

		hh.packetStore = append(hh.packetStore, &cachedPacket{t, st, f, tempPacket})
		if l.Enabled(context.Background(), slog.LevelDebug) {
			hh.hostinfo.logger(l).Debug("Packet store", "length", len(hh.packetStore), "stored", true)
		}

	} else {
		m.dropped.Inc(1)

		if l.Enabled(context.Background(), slog.LevelDebug) {
			hh.hostinfo.logger(l).Debug("Packet store", "length", len(hh.packetStore), "stored", false)
		}
	}
}

// ecmpGateways remembers whether each gateway of a multi-gateway route is up. A gateway is down once a handshake with
// it times out or the connection manager finds its tunnel dead, and up again once a handshake with it completes.
//
// A packet whose flow hashes to a gateway without a tunnel waits for that gateway's handshake instead of going to
// another gateway. Sending it elsewhere would split the flow: once the handshake completes, the rest of the flow goes
// to the gateway it hashes to, which has never seen it and, for TCP to a backend, resets it. Only a down gateway is
// passed over, and while it is, a flow that hashes to it goes to another gateway. Handshakes with it are retried as
// those packets arrive, and the first one to complete marks it up.
//
// That leaves two cases where a flow is still split, because the hash alone decides where a flow goes:
//   - A flow that started on another gateway while its own was down goes back to its own once a handshake with it
//     completes, and is reset there.
//   - That includes a flow started after a down gateway has recovered but before we know: its first packet goes to
//     another gateway and starts the handshake that tells us, so the window is one handshake.
//
// Only the routing path adds entries, for gateways of multi-gateway routes, so this holds one entry per such gateway
// however many other hosts we handshake with.
type ecmpGateways struct {
	sync.RWMutex
	up map[netip.Addr]bool
}

func newECMPGateways() *ecmpGateways {
	return &ecmpGateways{up: map[netip.Addr]bool{}}
}

// isUp reports whether gateway is up, and starts tracking gateway as up if it was not already.
func (g *ecmpGateways) isUp(gateway netip.Addr) bool {
	g.RLock()
	up, ok := g.up[gateway]
	g.RUnlock()

	if !ok {
		g.Lock()
		if _, ok := g.up[gateway]; !ok {
			g.up[gateway] = true
		}
		g.Unlock()
		return true
	}

	return up
}

// markDown marks any tracked gateway in addrs down.
func (g *ecmpGateways) markDown(addrs ...netip.Addr) {
	g.Lock()
	for _, addr := range addrs {
		if _, ok := g.up[addr]; ok {
			g.up[addr] = false
		}
	}
	g.Unlock()
}

// markUp marks any tracked gateway in addrs, which now have a tunnel, up.
func (g *ecmpGateways) markUp(addrs ...netip.Addr) {
	g.RLock()
	found := false
	for _, addr := range addrs {
		if up, ok := g.up[addr]; ok && !up {
			found = true
			break
		}
	}
	g.RUnlock()

	if !found {
		return
	}

	g.Lock()
	for _, addr := range addrs {
		if _, ok := g.up[addr]; ok {
			g.up[addr] = true
		}
	}
	g.Unlock()
}

func NewHandshakeManager(l *slog.Logger, mainHostMap *HostMap, lightHouse *LightHouse, outside udp.Conn, config HandshakeConfig) *HandshakeManager {
	hm := &HandshakeManager{
		vpnIps:                    map[netip.Addr]*HandshakeHostInfo{},
		indexes:                   map[uint32]*HandshakeHostInfo{},
		mainHostMap:               mainHostMap,
		lightHouse:                lightHouse,
		outside:                   outside,
		config:                    config,
		trigger:                   make(chan netip.Addr, config.triggerBuffer),
		OutboundHandshakeTimer:    NewLockingTimerWheel[outboundRetry](config.tryInterval, hsTimeout(config.retries, config.tryInterval)),
		messageMetrics:            config.messageMetrics,
		metricInitiated:           metrics.GetOrRegisterCounter("handshake_manager.initiated", nil),
		metricTimedOut:            metrics.GetOrRegisterCounter("handshake_manager.timed_out", nil),
		metricRejectedBlocklisted: metrics.GetOrRegisterCounter("handshake_manager.rejected.blocklisted", nil),
		ecmpGateways:              newECMPGateways(),
		l:                         l,
	}
	frag := config.fragment
	hm.frag.Store(&frag)
	hm.fragTable = fragment.NewTable[fragKey, fragSource](fragTableConfig)
	hm.cookies = newFragCookies(time.Now())
	hm.curveLimiter, _ = ratelimit.New(1, time.Second)
	return hm
}

func (hm *HandshakeManager) Run(ctx context.Context) {
	defer hm.stopped.Store(true)
	clockSource := time.NewTicker(hm.config.tryInterval)
	defer clockSource.Stop()

	for {
		select {
		case <-ctx.Done():
			return
		case vpnIP := <-hm.trigger:
			hm.handleOutbound(outboundRetry{vpnAddr: vpnIP}, true)
		case now := <-clockSource.C:
			hm.NextOutboundHandshakeTimerTick(now)
			hm.fragTable.Expire(now)
			hm.cookies.tick(now)
			hm.expireHybridResponders(now)
		}
	}
}

func (hm *HandshakeManager) HandleIncoming(via ViaSender, packet []byte, h *header.H) {
	// Gate on known handshake subtypes. Unknown subtypes (or future ones we
	// don't yet support) are dropped here rather than silently routed through
	// the IX path. Add a case when introducing a new pattern.
	switch h.Subtype {
	case header.HandshakeIXPSK0, header.HandshakeIXPSK0Fragmented, header.HandshakeIXHybrid, header.HandshakeIXHybridFragmented:
		// supported
	default:
		hm.l.Debug("dropping handshake with unsupported subtype", "from", via, "subtype", h.Subtype)
		return
	}

	// First remote allow list check before we know the vpnIp
	if !via.IsRelayed {
		if !hm.lightHouse.GetRemoteAllowList().AllowUnknownVpnAddr(via.UdpAddr.Addr()) {
			hm.l.Debug("lighthouse.remote_allow_list denied incoming handshake", "from", via)
			return
		}
	}

	if h.MessageCounter == 1 && !hm.acceptsMsg1(via, h) {
		return
	}

	if _, fragmented := header.FragmentedPattern(h.Subtype); fragmented {
		if hm.fragConfig().mode == fragmentNever {
			hm.l.Debug("dropping fragmented handshake, handshakes.fragment is never", "from", via)
			return
		}
		hm.handleFragment(via, packet, h)
	} else {
		hm.handleMessage(via, packet, h, msg1Info{validated: via.IsRelayed, received: len(packet)})
	}
}

// acceptsMsg1 reports whether the first message of a new handshake, or a fragment of one, is worth any work.
func (hm *HandshakeManager) acceptsMsg1(via ViaSender, h *header.H) bool {
	// The wire format requires RemoteIndex to be zero here (the initiator has no responder index to fill in yet),
	// and generateIndex never allocates 0, so any non-zero RemoteIndex on a stage-1 packet is malformed or someone
	// probing for an index collision. Drop without paying the cost of running noise on a pending Machine.
	if h.RemoteIndex != 0 {
		hm.l.Debug("dropping stage-1 handshake with non-zero RemoteIndex", "from", via, "remoteIndex", h.RemoteIndex)
		return false
	}
	return hm.answersPattern(via, h.Subtype)
}

// handleMessage takes a whole handshake message, as it arrived or reassembled from fragments. in says how it arrived.
func (hm *HandshakeManager) handleMessage(via ViaSender, packet []byte, h *header.H, in msg1Info) {
	// First message of a new handshake.
	if h.MessageCounter == 1 {
		hm.beginHandshake(via, packet, h, in)
		return
	}

	// Continuation messages must match a pending handshake by index.
	// Anything else is an orphaned packet (e.g., late retransmit after timeout) and is dropped.
	if hh := hm.queryIndex(h.RemoteIndex); hh != nil {
		hm.continueHandshake(via, hh, packet, in.fragmented)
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
func (hm *HandshakeManager) handshakeForRetry(retryAttempt outboundRetry, lighthouseTriggered bool) *HandshakeHostInfo {
	hm.RLock()
	defer hm.RUnlock()
	hh := hm.vpnIps[retryAttempt.vpnAddr]
	if retryAttempt.confirmingIndex != 0 {
		hh = hm.indexes[retryAttempt.confirmingIndex]
	}
	if hh == nil || (!lighthouseTriggered && hh.attempt != retryAttempt.attempt) {
		return nil
	}
	return hh
}

func (hm *HandshakeManager) NextOutboundHandshakeTimerTick(now time.Time) {
	hm.OutboundHandshakeTimer.Advance(now)
	for {
		r, has := hm.OutboundHandshakeTimer.Purge()
		if !has {
			break
		}
		hm.handleOutbound(r, false)
	}
}

// handleOutbound sends a handshake's outbound message again, or retires the handshake when retries have been exhausted.
// Nothing is sent for a retryAttempt that is no longer the peer's current attempt. A lighthouse trigger has no
// attempt number and is handled for whichever attempt is current.
func (hm *HandshakeManager) handleOutbound(retryAttempt outboundRetry, lighthouseTriggered bool) {
	hh := hm.handshakeForRetry(retryAttempt, lighthouseTriggered)
	if hh == nil {
		return
	}
	hh.Lock()
	defer hh.Unlock()

	vpnIp := retryAttempt.vpnAddr
	hostinfo := hh.hostinfo
	if hm.endIfConfirmed(hh) {
		return
	}
	if lighthouseTriggered && hh.outbound != nil && hh.outbound.sendOnReturnPath != nil {
		// A lighthouse trigger means new addresses for the peer, and this message is not sent to new addresses.
		return
	}

	// If we are out of time, clean up
	if hh.counter >= hm.config.retries {
		fields := []any{
			"udpAddrs", hh.hostinfo.remotes.CopyAddrs(hm.mainHostMap.GetPreferredRanges()),
			"initiatorIndex", hh.hostinfo.localIndexId,
			"durationNs", time.Since(hh.startTime).Nanoseconds(),
		}
		// hh.machine can be nil here if buildStage0Packet never got as far as making one
		// (e.g., no certificate available). In that case there's no useful
		// handshake metadata to log.
		if hh.machine != nil {
			fields = append(fields, "handshake", m{
				"stage": uint64(hh.machine.MessageIndex()),
				"style": header.SubTypeName(header.Handshake, hh.machine.Subtype()),
			})
		}
		if hh.confirming {
			// The tunnel has been up since the last message was first sent, and nothing from the peer decrypted on it.
			hh.hostinfo.logger(hm.l).Info("Handshake timed out, the peer never confirmed it; closing tunnel", fields...)
			hm.f.closeTunnel(hostinfo)
		} else {
			hh.hostinfo.logger(hm.l).Info("Handshake timed out", fields...)
		}
		hm.metricTimedOut.Inc(1)
		hm.ecmpGateways.markDown(vpnIp)
		hm.DeleteHostInfo(hostinfo)
		return
	}

	// Increment the counter to increase our delay, linear backoff
	hh.counter++

	// Check if we have a handshake packet to transmit yet
	if hh.outbound == nil {
		if !hm.buildStage0Packet(hh) {
			hm.OutboundHandshakeTimer.Add(retryAttempt, hm.config.tryInterval*time.Duration(hh.counter))
			return
		}
	}

	if hh.outbound.sendOnReturnPath != nil {
		if hm.l.Enabled(context.Background(), slog.LevelDebug) {
			hostinfo.logger(hm.l).Debug("Resending handshake message, not answered yet",
				"attempts", hh.counter,
				"handshake", m{"stage": uint64(hh.machine.MessageIndex()), "style": header.SubTypeName(header.Handshake, hh.machine.Subtype())},
			)
		}
		hm.sendOutbound(hh)
		if hh.confirming {
			// If the peer already has the tunnel, it ignores further handshake messages, and what was lost was its
			// first packet to us. A TestRequest over the tunnel gets a TestReply in that case.
			hm.sendTest(hostinfo, header.TestRequest)
		}
		hm.OutboundHandshakeTimer.Add(retryAttempt, hm.config.tryInterval*time.Duration(hh.counter))
		return
	}

	// A first message is sent to every address known for the peer, and through every relay.
	remotes := hostinfo.remotes.CopyAddrs(hm.mainHostMap.GetPreferredRanges())
	remotesHaveChanged := !slices.Equal(remotes, hh.lastRemotes)

	// We only care about a lighthouse trigger if we have new remotes to send to.
	// This is a very specific optimization for a fast lighthouse reply.
	if lighthouseTriggered && !remotesHaveChanged {
		// If we didn't return here a lighthouse could cause us to aggressively send handshakes
		return
	}

	// msg1 as fragments offers fresh symbols every attempt: now goes out at once, later after the repair delay.
	now, later, err := hh.outbound.packets()
	if err != nil {
		hostinfo.logger(hm.l).Error("Failed to fragment handshake", "error", err)
		hm.OutboundHandshakeTimer.Add(retryAttempt, hm.config.tryInterval*time.Duration(hh.counter))
		return
	}
	subtype := hh.machine.Subtype()
	if hh.outbound.sender != nil {
		// A sender only exists for a subtype with a fragmented form.
		subtype, _ = header.FragmentedSubtype(subtype)
	}
	hsFields := m{
		"stage": uint64(hh.machine.MessageIndex()),
		"style": header.SubTypeName(header.Handshake, subtype),
	}

	hh.lastRemotes = remotes

	// This will generate a load of queries for hosts with only 1 ip
	// (such as ones registered to the lighthouse with only a private IP)
	// So we only do it one time after attempting 5 handshakes already.
	if len(remotes) <= 1 && hh.counter == 5 {
		// If we only have 1 remote it is highly likely our query raced with the other host registered within the lighthouse
		// Our vpnIp here has a tunnel with a lighthouse but has yet to send a host update packet there so we only know about
		// the learned public ip for them. Query again to short circuit the promotion counter
		hm.lightHouse.QueryServer(vpnIp)
	}

	// Send the handshake to all known ips, stage 2 takes care of assigning the hostinfo.remote based on the first to reply
	var sentTo []netip.AddrPort
	hostinfo.remotes.ForEach(hm.mainHostMap.GetPreferredRanges(), func(addr netip.AddrPort, _ bool) {
		err := hm.sendFragmented(now, later, func(p []byte) error {
			return hm.outside.WriteTo(p, addr)
		}, hh.repairOwner())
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

	hm.f.relayManager.StartRelays(hm.f, vpnIp, hh, now, later)

	// If a lighthouse triggered this attempt then we are still in the timer wheel and do not need to re-add
	if !lighthouseTriggered {
		hm.OutboundHandshakeTimer.Add(retryAttempt, hm.config.tryInterval*time.Duration(hh.counter))
	}
}

// setOutbound replaces hh's outbound message with msg, which was written in answer to a message received by via.
// answeringFragments is true if that received message arrived as fragments.
// If msg can not be sent at all, an error is returned and the outbound message is left unchanged.
func (hm *HandshakeManager) setOutbound(hh *HandshakeHostInfo, msg []byte, via ViaSender, answeringFragments bool) error {
	outbound := &outboundMessage{msg: msg}
	var err error
	if outbound.sendOnReturnPath, err = hm.sendTo(via); err != nil {
		return err
	}
	if hm.shouldFragment(len(msg), answeringFragments) {
		if outbound.sender, err = fragment.NewSender(msg, hh.hostinfo.localIndexId); err != nil {
			return err
		}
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
func (hm *HandshakeManager) sendOutbound(hh *HandshakeHostInfo) {
	if hh.outbound == nil || hh.outbound.sendOnReturnPath == nil {
		return
	}
	now, later, err := hh.outbound.packets()
	if err == nil {
		if hh.confirming {
			// The repair fragments are sent with the data fragments rather than after the repair delay. The packets
			// cached during the handshake are sent right after this message, and the peer drops any that arrive
			// before the message is reassembled. With a delayed repair, one lost fragment would lose all of them.
			now, later = append(now, later...), nil
		}
		err = hm.sendFragmented(now, later, hh.outbound.sendOnReturnPath, hh.repairOwner())
	}
	if err != nil {
		hh.hostinfo.logger(hm.l).Debug("Failed to send handshake message", "error", err)
	}
}

// endIfConfirmed deletes hh if it is confirming and either a packet from the peer has decrypted on its tunnel or the
// tunnel is no longer in the main hostmap. It reports whether it did.
func (hm *HandshakeManager) endIfConfirmed(hh *HandshakeHostInfo) bool {
	if !hh.confirming {
		return false
	}
	hostinfo := hh.hostinfo
	switch {
	case hm.mainHostMap.QueryIndex(hostinfo.localIndexId) != hostinfo:
		// Closed already.
	case hostinfo.ConnectionState.heardFromPeer(uint64(hh.machine.MessageIndex())):
	default:
		return false
	}
	hm.DeleteHostInfo(hostinfo)
	return true
}

// testReplyReceived ends the handshake that is confirming on hostinfo's tunnel, if there is one, rather than leave
// that to its next retry. A responder sends a TestReply when it completes a handshake whose last message was the
// initiator's.
func (hm *HandshakeManager) testReplyReceived(hostinfo *HostInfo) {
	hh := hm.queryIndex(hostinfo.localIndexId)
	if hh == nil || hh.hostinfo != hostinfo {
		return
	}
	hh.Lock()
	defer hh.Unlock()
	hm.endIfConfirmed(hh)
}

// sendTest sends an empty test packet over a tunnel that a handshake just brought up. A responder sends a TestReply
// when it completes a handshake whose last message was the initiator's, which confirms that message arrived. A
// confirming initiator sends a TestRequest with each retry, so that a responder which already has the tunnel sends
// another TestReply.
func (hm *HandshakeManager) sendTest(hostinfo *HostInfo, st header.MessageSubType) {
	cs := hostinfo.ConnectionState
	if cs == nil {
		// No tunnel, so no keys to send with.
		return
	}
	// The packet is empty, so even relayed it is just two headers and two tags.
	out := make([]byte, 2*(header.Len+cs.eKey.Overhead()))
	hm.f.send(header.Test, st, cs, hostinfo, []byte{}, make([]byte, 12, 12), out)
}

// GetOrHandshake will try to find a hostinfo with a fully formed tunnel or start a new handshake if one is not present
// The 2nd argument will be true if the hostinfo is ready to transmit traffic
func (hm *HandshakeManager) GetOrHandshake(vpnIp netip.Addr, cacheCb func(*HandshakeHostInfo)) (*HostInfo, bool) {
	hm.mainHostMap.RLock()
	h, ok := hm.mainHostMap.Hosts[vpnIp]
	hm.mainHostMap.RUnlock()

	if ok {
		// Do not attempt promotion if you are a lighthouse
		if !hm.lightHouse.amLighthouse {
			h.TryPromoteBest(hm.mainHostMap.GetPreferredRanges(), hm.f)
		}
		return h, true
	}

	return hm.StartHandshake(vpnIp, cacheCb), false
}

// StartHandshake will ensure a handshake is currently being attempted for the provided vpn ip
func (hm *HandshakeManager) StartHandshake(vpnAddr netip.Addr, cacheCb func(*HandshakeHostInfo)) *HostInfo {
	hm.Lock()

	if hh, ok := hm.vpnIps[vpnAddr]; ok {
		// We are already trying to handshake with this vpn ip
		if cacheCb != nil {
			cacheCb(hh)
		}
		hm.Unlock()
		return hh.hostinfo
	}

	hostinfo := &HostInfo{
		vpnAddrs:        []netip.Addr{vpnAddr},
		HandshakePacket: make(map[uint8][]byte, 0),
		// Attached here so a pending hostinfo never exists without one: SetRemote dereferences
		// it, and create-tunnel -address can reach SetRemote before the handshake loop runs.
		remotes: hm.lightHouse.QueryCache([]netip.Addr{vpnAddr}),
		relayState: RelayState{
			relays:         nil,
			relayForByAddr: map[netip.Addr]*Relay{},
			relayForByIdx:  map[uint32]*Relay{},
		},
	}

	hm.attempts++
	hh := &HandshakeHostInfo{
		hostinfo:  hostinfo,
		startTime: time.Now(),
		attempt:   hm.attempts,
	}
	hm.vpnIps[vpnAddr] = hh
	hm.metricInitiated.Inc(1)
	hm.OutboundHandshakeTimer.Add(outboundRetry{vpnAddr: vpnAddr, attempt: hh.attempt}, hm.config.tryInterval)

	if cacheCb != nil {
		cacheCb(hh)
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

	hm.Unlock()
	hm.lightHouse.QueryServer(vpnAddr)
	// If this host came from a static_map hostname its addresses may have moved, retries will pick up anything new
	hostinfo.remotes.ResolveHostnames()
	return hostinfo
}

var (
	ErrExistingHostInfo    = errors.New("existing hostinfo")
	ErrAlreadySeen         = errors.New("already seen")
	errPeerRefused         = errors.New("peer refused")
	ErrLocalIndexCollision = errors.New("local index collision")
)

// CheckAndComplete checks for any conflicts in the main and pending hostmap
// before adding hostinfo to main. If err is nil, it was added. Otherwise err will be:
//
// ErrAlreadySeen if we already have an entry in the hostmap that has seen the
// exact same handshake packet
//
// ErrExistingHostInfo if we already have an entry in the hostmap for this
// VpnIp and the new handshake was older than the one we currently have
//
// ErrLocalIndexCollision if we already have an entry in the main or pending
// hostmap for the hostinfo.localIndexId.
func (hm *HandshakeManager) CheckAndComplete(hostinfo *HostInfo, f *Interface) (*HostInfo, error) {
	hm.mainHostMap.Lock()
	defer hm.mainHostMap.Unlock()
	hm.Lock()
	defer hm.Unlock()

	// Check if we already have a tunnel with this vpn ip
	existingHostInfo, found := hm.mainHostMap.Hosts[hostinfo.vpnAddrs[0]]
	if found && existingHostInfo != nil {
		// Is it just a delayed handshake packet? Check every hostinfo we hold for this address.
		for _, testHostInfo := range hm.mainHostMap.unlockedGetHostList(hostinfo.vpnAddrs[0]) {
			if bytes.Equal(hostinfo.HandshakePacket[handshakePacketStage0], testHostInfo.HandshakePacket[handshakePacketStage0]) {
				return testHostInfo, ErrAlreadySeen
			}
		}

		// Is this a newer handshake?
		if existingHostInfo.lastHandshakeTime >= hostinfo.lastHandshakeTime && !existingHostInfo.ConnectionState.initiator {
			return existingHostInfo, ErrExistingHostInfo
		}

		existingHostInfo.logger(hm.l).Info("Taking new handshake")
	}

	existingIndex, found := hm.mainHostMap.Indexes[hostinfo.localIndexId]
	if found {
		// We have a collision, but for a different hostinfo
		return existingIndex, ErrLocalIndexCollision
	}

	existingPendingIndex, found := hm.indexes[hostinfo.localIndexId]
	if found && existingPendingIndex.hostinfo != hostinfo {
		// We have a collision, but for a different hostinfo
		return existingPendingIndex.hostinfo, ErrLocalIndexCollision
	}

	existingRemoteIndex, found := hm.mainHostMap.RemoteIndexes[hostinfo.remoteIndexId]
	if found && existingRemoteIndex != nil && existingRemoteIndex.vpnAddrs[0] != hostinfo.vpnAddrs[0] {
		// We have a collision, but this can happen since we can't control
		// the remote ID. Just log about the situation as a note.
		hostinfo.logger(hm.l).Info("New host shadows existing host remoteIndex",
			"collision", existingRemoteIndex.vpnAddrs,
		)
	}

	hm.mainHostMap.unlockedAddHostInfo(hostinfo, f)
	hm.ecmpGateways.markUp(hostinfo.vpnAddrs...)
	return existingHostInfo, nil
}

// Complete is a simpler version of CheckAndComplete when we already know we
// won't have a localIndexId collision because we already have an entry in the
// pendingHostMap. It brings up the tunnel of hh, an initiator, and removes hh from the map by peer address, since
// the tunnel now exists. If hh is confirming it stays in the map by index.
func (hm *HandshakeManager) Complete(hh *HandshakeHostInfo, f *Interface) {
	hostinfo := hh.hostinfo
	hm.mainHostMap.Lock()
	defer hm.mainHostMap.Unlock()
	hm.Lock()
	defer hm.Unlock()

	existingRemoteIndex, found := hm.mainHostMap.RemoteIndexes[hostinfo.remoteIndexId]
	if found && existingRemoteIndex != nil {
		// We have a collision, but this can happen since we can't control
		// the remote ID. Just log about the situation as a note.
		hostinfo.logger(hm.l).Info("New host shadows existing host remoteIndex",
			"collision", existingRemoteIndex.vpnAddrs,
		)
	}

	// We need to remove from the pending hostmap first to avoid undoing work when after to the main hostmap.
	if hh.confirming {
		hm.unlockedDeleteVpnAddrs(hostinfo)
	} else {
		hm.unlockedDeleteHostInfo(hostinfo)
	}
	hm.mainHostMap.unlockedAddHostInfo(hostinfo, f)
	hm.ecmpGateways.markUp(hostinfo.vpnAddrs...)
}

// allocateIndex generates a unique localIndexId for this HostInfo
// and adds it to the pendingHostMap. Will error if we are unable to generate
// a unique localIndexId
func (hm *HandshakeManager) allocateIndex(hh *HandshakeHostInfo) (uint32, error) {
	hm.mainHostMap.RLock()
	defer hm.mainHostMap.RUnlock()
	hm.Lock()
	defer hm.Unlock()

	for range 32 {
		index, err := generateIndex(hm.l)
		if err != nil {
			return 0, err
		}

		_, inPending := hm.indexes[index]
		_, inMain := hm.mainHostMap.Indexes[index]

		if !inMain && !inPending {
			hh.hostinfo.localIndexId = index
			hm.indexes[index] = hh
			return index, nil
		}
	}

	return 0, errors.New("failed to generate unique localIndexId")
}

// settle is called when a pending handshake's Machine has taken a step, by whoever holds hh. A handshake is pending
// for as long as its Machine has a message to send or to wait for, and after that only while it is confirming. A
// handshake whose Machine is failed or abandoned is deleted here. So is a completed one that is not confirming, if
// it was not deleted already: by then its tunnel is up, or it was dropped.
func (hm *HandshakeManager) settle(hh *HandshakeHostInfo) {
	switch hh.machine.State() {
	case handshake.StateStart, handshake.StateAwaitingPeer:
		return
	case handshake.StateComplete:
		if hh.confirming {
			return
		}
	}
	hm.DeleteHostInfo(hh.hostinfo)
}

func (hm *HandshakeManager) DeleteHostInfo(hostinfo *HostInfo) {
	hm.Lock()
	defer hm.Unlock()
	hm.unlockedDeleteHostInfo(hostinfo)
}

// unlockedDeleteVpnAddrs removes hostinfo's handshake from the map by peer address.
func (hm *HandshakeManager) unlockedDeleteVpnAddrs(hostinfo *HostInfo) {
	for _, addr := range hostinfo.vpnAddrs {
		if cur, ok := hm.vpnIps[addr]; ok && cur.hostinfo == hostinfo {
			delete(hm.vpnIps, addr)
		}
	}

	if len(hm.vpnIps) == 0 {
		hm.vpnIps = map[netip.Addr]*HandshakeHostInfo{}
	}
}

func (hm *HandshakeManager) unlockedDeleteHostInfo(hostinfo *HostInfo) {
	hm.unlockedDeleteVpnAddrs(hostinfo)

	if cur, ok := hm.indexes[hostinfo.localIndexId]; ok && cur.hostinfo == hostinfo {
		delete(hm.indexes, hostinfo.localIndexId)
	}
	if len(hm.indexes) == 0 {
		hm.indexes = map[uint32]*HandshakeHostInfo{}
	}

	if hm.l.Enabled(context.Background(), slog.LevelDebug) {
		hm.l.Debug("Pending hostmap hostInfo deleted",
			"hostMap", m{"mapTotalSize": len(hm.vpnIps),
				"vpnAddrs": hostinfo.vpnAddrs, "indexNumber": hostinfo.localIndexId, "remoteIndexNumber": hostinfo.remoteIndexId},
		)
	}
}

// copyPending returns a copy of the hostinfo of the handshake pending with vpnAddr, or nil. The handshake changes
// that hostinfo as it goes, so the copy is made while it can not.
func (hm *HandshakeManager) copyPending(vpnAddr netip.Addr) *ControlHostInfo {
	hh := hm.queryVpnIp(vpnAddr)
	if hh == nil {
		return nil
	}
	hh.Lock()
	defer hh.Unlock()
	hm.RLock()
	defer hm.RUnlock()
	ch := copyHostInfo(hh.hostinfo, hm.mainHostMap.GetPreferredRanges())
	return &ch
}

func (hm *HandshakeManager) QueryVpnAddr(vpnIp netip.Addr) *HostInfo {
	hh := hm.queryVpnIp(vpnIp)
	if hh != nil {
		return hh.hostinfo
	}
	return nil

}

func (hm *HandshakeManager) queryVpnIp(vpnIp netip.Addr) *HandshakeHostInfo {
	hm.RLock()
	defer hm.RUnlock()
	return hm.vpnIps[vpnIp]
}

func (hm *HandshakeManager) QueryIndex(index uint32) *HostInfo {
	hh := hm.queryIndex(index)
	if hh != nil {
		return hh.hostinfo
	}
	return nil
}

func (hm *HandshakeManager) queryIndex(index uint32) *HandshakeHostInfo {
	hm.RLock()
	defer hm.RUnlock()
	return hm.indexes[index]
}

func (hm *HandshakeManager) GetPreferredRanges() []netip.Prefix {
	return hm.mainHostMap.GetPreferredRanges()
}

func (hm *HandshakeManager) ForEachVpnAddr(f controlEach) {
	hm.RLock()
	defer hm.RUnlock()

	for _, v := range hm.vpnIps {
		f(v.hostinfo)
	}
}

func (hm *HandshakeManager) ForEachIndex(f controlEach) {
	hm.RLock()
	defer hm.RUnlock()

	for _, v := range hm.indexes {
		f(v.hostinfo)
	}
}

func (hm *HandshakeManager) EmitStats() {
	hm.RLock()
	hostLen := len(hm.vpnIps)
	indexLen := len(hm.indexes)
	hm.RUnlock()

	metrics.GetOrRegisterGauge("hostmap.pending.hosts", nil).Update(int64(hostLen))
	metrics.GetOrRegisterGauge("hostmap.pending.indexes", nil).Update(int64(indexLen))
	hm.mainHostMap.EmitStats()
}

// Utility functions below

func generateIndex(l *slog.Logger) (uint32, error) {
	b := make([]byte, 4)

	// Let zero mean we don't know the ID, so don't generate zero
	var index uint32
	for index == 0 {
		_, err := rand.Read(b)
		if err != nil {
			l.Error("Failed to generate index", "error", err)
			return 0, err
		}

		index = binary.BigEndian.Uint32(b)
	}

	if l.Enabled(context.Background(), slog.LevelDebug) {
		l.Debug("Generated index", "index", index)
	}
	return index, nil
}

func hsTimeout(tries int64, interval time.Duration) time.Duration {
	return time.Duration(tries / 2 * ((2 * int64(interval)) + (tries-1)*int64(interval)))
}

// buildStage0Packet creates the initial handshake packet for the initiator.
func (hm *HandshakeManager) buildStage0Packet(hh *HandshakeHostInfo) bool {
	if hh.machine != nil {
		// An earlier try failed after its Machine was attached. That Machine is spent and is not replaced, see
		// HandshakeHostInfo.machine, so this handshake times out and the next packet starts another.
		return false
	}

	cs := hm.f.pki.getCertState()
	v := cs.DefaultVersion()
	if hh.initiatingVersionOverride != cert.VersionPre1 {
		v = hh.initiatingVersionOverride
	} else if v < cert.Version2 {
		for _, a := range hh.hostinfo.vpnAddrs {
			if a.Is6() {
				v = cert.Version2
				break
			}
		}
	}

	cred := cs.GetCredential(v)
	if cred == nil {
		hm.f.l.Error("Unable to handshake with host because no certificate is available",
			"vpnAddrs", hh.hostinfo.vpnAddrs, "certVersion", v)
		return false
	}

	machine, err := handshake.NewMachine(
		v, cs.GetCredential,
		hm.certVerifier(), func() (uint32, error) { return hm.allocateIndex(hh) },
		true, patternFor(cred.Cert.Curve()),
	)
	if err != nil {
		hm.f.l.Error("Failed to create handshake machine",
			"vpnAddrs", hh.hostinfo.vpnAddrs, "error", err)
		return false
	}

	// Initiate allocates the index, which puts hh in hm.indexes, so the Machine is attached first.
	hh.machine = machine
	msg, err := machine.Initiate(nil)
	if err != nil {
		hm.f.l.Error("Failed to initiate handshake",
			"vpnAddrs", hh.hostinfo.vpnAddrs, "error", err)
		return false
	}

	outbound := &outboundMessage{msg: msg}
	if hm.shouldFragment(len(msg), false) {
		if err := outbound.useFragments(hh.hostinfo.localIndexId); err != nil {
			hm.f.l.Error("Failed to fragment handshake",
				"vpnAddrs", hh.hostinfo.vpnAddrs, "error", err)
			return false
		}
	}

	// hostinfo.ConnectionState stays nil until the handshake completes in
	// continueHandshake. Pre-completion control surfaces guard with nil
	// checks; the data plane never observes a pending hostinfo.
	hh.outbound = outbound
	return true
}

// beginHandshake handles an incoming handshake packet that doesn't match any
// existing pending handshake. It creates a new responder Machine and processes
// the first message. in says how it arrived, which decides how it is answered.
func (hm *HandshakeManager) beginHandshake(via ViaSender, packet []byte, h *header.H, in msg1Info) {
	f := hm.f
	cs := f.pki.getCertState()

	v := cs.DefaultVersion()
	if cs.GetCredential(v) == nil {
		f.l.Error("Unable to handshake with host because no certificate is available",
			"from", via, "certVersion", v)
		return
	}

	// h may be a fragment's header, packet is always the message reassembled.
	subtype := patternOf(h.Subtype)

	// The Machine takes its index when it builds msg2. That reserves the index and makes hh findable under it, as it
	// does for an initiator, so a pattern that goes on to a msg3 is already pending when msg2 leaves. hh is held
	// until then, and stays pending after only if its Machine is waiting for the peer.
	hostinfo := &HostInfo{
		relayState: RelayState{
			relays:         nil,
			relayForByAddr: map[netip.Addr]*Relay{},
			relayForByIdx:  map[uint32]*Relay{},
		},
	}
	hh := &HandshakeHostInfo{hostinfo: hostinfo, startTime: time.Now()}
	hh.Lock()
	defer hh.Unlock()

	// What the Machine asks once it has read msg1, before it builds msg2 or takes an index: is the peer's
	// certificate good, will we talk to this peer, and is this a msg1 we answered before. A no fails the Machine.
	var (
		vpnAddrs            []netip.Addr
		anyVpnAddrsInCommon bool
		repeatOf            *HostInfo
	)
	verifyCert := hm.certVerifier()
	accept := func(c cert.Certificate) (*cert.CachedCertificate, error) {
		verified, err := verifyCert(c)
		if err != nil {
			return nil, err
		}
		var ok bool
		if vpnAddrs, anyVpnAddrsInCommon, ok = hm.validatePeerCert(via, verified); !ok {
			return nil, errPeerRefused
		}
		if repeatOf = hm.alreadyAnswered(vpnAddrs[0], packet[header.Len:]); repeatOf != nil {
			return nil, ErrAlreadySeen
		}
		return verified, nil
	}

	machine, err := handshake.NewMachine(
		v, cs.GetCredential,
		accept, func() (uint32, error) { return hm.allocateIndex(hh) },
		false, subtype,
	)
	if err != nil {
		f.l.Error("Failed to create handshake machine", "from", via, "error", err)
		return
	}
	hh.machine = machine
	defer hm.settle(hh)

	response, result, err := machine.ProcessPacket(nil, packet)
	switch {
	case err == nil:
	case errors.Is(err, ErrAlreadySeen):
		// An initiator repeats msg1 until msg2 reaches it. A repeat gets the msg2 the first copy got.
		hm.answerAlreadySeen(via, repeatOf, in)
		return
	case errors.Is(err, errPeerRefused):
		// validatePeerCert said why.
		return
	default:
		level := slog.LevelError
		if errors.Is(err, cert.ErrBlockListed) {
			level = slog.LevelDebug
			hm.metricRejectedBlocklisted.Inc(1)
		}
		f.l.Log(context.Background(), level, "Failed to process handshake packet", "from", via, "error", err)
		return
	}

	if machine.State() == handshake.StateAwaitingPeer && !handshake.IsHybrid(subtype) {
		// Only a hybrid pattern keeps a responder waiting for another message. Any other pattern that does not
		// finish with msg1 has no pending responder for the next message to find, so fail loudly rather than
		// silently dropping the in-flight handshake.
		f.l.Error("multi-message handshake responder is not supported",
			"from", via, "error", handshake.ErrMultiMessageUnsupported)
		machine.Abandon()
		return
	}

	remoteCert := machine.PeerCert()
	if remoteCert == nil {
		f.l.Error("Handshake did not produce a peer certificate", "from", via)
		machine.Abandon()
		return
	}

	// A msg1 the fragment table reassembled is held by nothing else. One that came whole aliases the listener's
	// incoming buffer, so that copy must stay.
	msg1 := packet[header.Len:]
	if !in.fragmented {
		msg1 = bytes.Clone(msg1)
	}

	// hh can be found by its index already, so the rest of its hostinfo is filled in under the lock those who look
	// through the indexes hold. Its msg1 goes in here and not before, so the check for a repeat never finds hh itself.
	remotes := f.lightHouse.QueryCache(vpnAddrs)
	hm.Lock()
	hostinfo.remoteIndexId = machine.RemoteIndex()
	hostinfo.vpnAddrs = vpnAddrs
	hostinfo.remotes = remotes
	// response was freshly allocated by ProcessPacket; safe to retain directly.
	hostinfo.HandshakePacket = map[uint8][]byte{
		handshakePacketStage0: msg1,
		handshakePacketStage2: response,
	}
	hm.Unlock()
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
		"handshake", m{"stage": uint64(machine.MessageIndex()), "style": header.SubTypeName(header.Handshake, machine.Subtype())},
	)

	if machine.State() == handshake.StateAwaitingPeer {
		// The pattern has another message for us to read before the tunnel can come up.
		hm.sendHandshakeResponse(via, response, hostinfo, false, in)
		return
	}
	if hm.finishResponder(via, hostinfo, result, subtype, in) {
		hm.sendHandshakeResponse(via, response, hostinfo, false, in)
	}
}

// finishResponder brings up the tunnel of a handshake we answered, once its Machine is done: after msg1 for a pattern
// that ends there, after the last message for one that goes on. It reports whether the tunnel is up; when it is not,
// a conflict with a tunnel we already have, that has been dealt with. in says how the message that finished the
// handshake arrived.
func (hm *HandshakeManager) finishResponder(via ViaSender, hostinfo *HostInfo, result *handshake.Result, subtype header.MessageSubType, in msg1Info) bool {
	f := hm.f
	connState, err := newConnectionStateFromResult(result)
	if err != nil {
		f.l.Error("Discarding handshake with an invalid message index", "error", err, "vpnAddrs", hostinfo.vpnAddrs)
		return false
	}
	hostinfo.ConnectionState = connState
	hostinfo.lastHandshakeTime = result.HandshakeTime
	hostinfo.buildNetworks(f.myVpnNetworksTable, result.RemoteCert.Certificate)

	existing, err := hm.CheckAndComplete(hostinfo, f)
	if err != nil {
		hm.handleCheckAndCompleteError(err, existing, hostinfo, via, subtype, in)
		return false
	}

	hostinfo.remotes.RefreshFromHandshake(hostinfo.vpnAddrs)
	// Don't wait for UpdateWorker
	if f.lightHouse.IsAnyLighthouseAddr(hostinfo.vpnAddrs) {
		f.lightHouse.TriggerUpdate()
	}
	return true
}

// continueHandshake feeds a whole handshake message to the handshake pending under its index.
// That handshake's role says which message it reads next: an initiator msg2, a hybrid responder msg3.
func (hm *HandshakeManager) continueHandshake(via ViaSender, hh *HandshakeHostInfo, packet []byte, fragmented bool) {
	if !hh.machine.Initiator() {
		hm.continueAsResponder(via, hh, packet, fragmented)
	} else {
		hm.continueAsInitiator(via, hh, packet, fragmented)
	}
}

// continueAsInitiator feeds an incoming packet to an initiator's pending handshake Machine. fragmented says the packet
// came as fragments, so its sender reads them too.
func (hm *HandshakeManager) continueAsInitiator(via ViaSender, hh *HandshakeHostInfo, packet []byte, fragmented bool) {
	f := hm.f

	hh.Lock()
	defer hh.Unlock()

	// Re-verify hh is still tracked. Between queryIndex returning and us taking
	// hh.Lock, handleOutbound may have timed out and deleted it. Once we hold
	// hh.Lock no other deleter can race our index: handleOutbound also takes
	// hh.Lock first, and handleRecvError targets a main-hostmap entry with a
	// different localIndexId.
	hm.RLock()
	cur, ok := hm.indexes[hh.hostinfo.localIndexId]
	hm.RUnlock()
	if !ok || cur != hh {
		return
	}

	hostinfo := hh.hostinfo
	if !via.IsRelayed {
		if !f.lightHouse.GetRemoteAllowList().AllowAll(hostinfo.vpnAddrs, via.UdpAddr.Addr()) {
			f.l.Debug("lighthouse.remote_allow_list denied incoming handshake",
				"vpnAddrs", hostinfo.vpnAddrs, "from", via)
			return
		}
	}

	machine := hh.machine
	if machine == nil {
		f.l.Error("No handshake machine available for continuation",
			"vpnAddrs", hostinfo.vpnAddrs, "from", via)
		hm.DeleteHostInfo(hostinfo)
		return
	}

	if machine.State() != handshake.StateAwaitingPeer {
		// The Machine is not waiting for a message. For a confirming handshake, whose Machine is complete, this is a
		// late copy of a message already read.
		return
	}

	// From here the handshake stays pending only if its Machine still waits for the peer, or it is confirming:
	// every other return below drops it, unless its tunnel came up first.
	defer hm.settle(hh)

	response, result, err := machine.ProcessPacket(nil, packet)
	if err != nil {
		if errors.Is(err, cert.ErrBlockListed) {
			hm.metricRejectedBlocklisted.Inc(1)
		}
		// Recoverable errors are routine noise, log at Debug. Fatal errors get a Warn.
		if machine.State() == handshake.StateFailed {
			f.l.Warn("Failed to process handshake packet, abandoning",
				"vpnAddrs", hostinfo.vpnAddrs, "from", via, "error", err)
		} else {
			f.l.Debug("Failed to process handshake packet",
				"vpnAddrs", hostinfo.vpnAddrs, "from", via, "error", err)
		}
		return
	}

	if machine.State() == handshake.StateAwaitingPeer {
		// The pattern has more messages. If one was written here, it becomes the outbound message. It is sent now,
		// and its first retry is at the time already scheduled for the previous message.
		if response != nil {
			if err := hm.setOutbound(hh, response, via, fragmented); err != nil {
				f.l.Error("Failed to send handshake message, abandoning",
					"vpnAddrs", hostinfo.vpnAddrs, "from", via, "error", err)
				machine.Abandon()
				return
			}
			hm.sendOutbound(hh)
		}
		return
	}

	// Handshake complete; build the ConnectionState now that we have keys and a verified peer cert.
	cs, err := newConnectionStateFromResult(result)
	if err != nil {
		f.l.Error("Discarding handshake with an invalid message index", "error", err, "vpnAddrs", hostinfo.vpnAddrs)
		return
	}
	hostinfo.ConnectionState = cs

	remoteCert := result.RemoteCert
	if remoteCert == nil {
		f.l.Error("Handshake completed without peer certificate",
			"vpnAddrs", hostinfo.vpnAddrs, "from", via)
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
	for i, network := range vpnNetworks {
		// inside.go drops self-routed packets at the firewall stage, but we'd
		// rather not let a self-handshake complete in the first place: it
		// wastes a hostmap slot, suppresses no log, and obscures routing
		// misconfig. Explicit refusal here mirrors the responder-side check
		// in validatePeerCert.
		if f.myVpnAddrsTable.Contains(network.Addr()) {
			f.l.Error("Refusing to handshake with myself",
				"vpnNetworks", vpnNetworks,
				"from", via,
				"certName", remoteCert.Certificate.Name(),
				"certVersion", remoteCert.Certificate.Version(),
				"fingerprint", remoteCert.Fingerprint,
				"issuer", remoteCert.Certificate.Issuer(),
				"handshake", m{"stage": uint64(machine.MessageIndex()), "style": header.SubTypeName(header.Handshake, machine.Subtype())},
			)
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
			"handshake", m{"stage": uint64(machine.MessageIndex()), "style": header.SubTypeName(header.Handshake, machine.Subtype())},
		)

		// This one has to be gone before the next can start, so it does not wait for settle.
		hm.DeleteHostInfo(hostinfo)
		hm.StartHandshake(hostinfo.vpnAddrs[0], func(newHH *HandshakeHostInfo) {
			newHH.hostinfo.remotes.BlockRemote(via)
			newHH.packetStore = hh.packetStore
			hh.packetStore = []*cachedPacket{}
		})
		// sendCloseTunnel may take the hostmap lock, so it must not run under the handshake
		// manager lock that StartHandshake holds around the callback.
		hostinfo.vpnAddrs = vpnAddrs
		f.sendCloseTunnel(hostinfo)
		return
	}

	if response != nil {
		// The pattern ends with a message of ours, which no handshake message acknowledges. It is resent until a
		// packet from the peer decrypts on the tunnel.
		if err := hm.setOutbound(hh, response, via, fragmented); err != nil {
			f.l.Error("Failed to send handshake message, abandoning",
				"vpnAddrs", hostinfo.vpnAddrs, "from", via, "error", err)
			return
		}
		hh.confirming = true
	}

	hostinfo.vpnAddrs = vpnAddrs
	hostinfo.buildNetworks(f.myVpnNetworksTable, remoteCert.Certificate)

	hm.Complete(hh, f)

	// Complete removed the handshake from the map by peer address, so no more packets are added to its store.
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
		"handshake", m{"stage": uint64(machine.MessageIndex()), "style": header.SubTypeName(header.Handshake, machine.Subtype())},
		"durationNs", duration,
		"sentCachedPackets", len(hh.packetStore),
	)

	if hh.confirming {
		// Our last message is sent before the cached packets, which the peer can not decrypt until it has read it.
		hm.sendOutbound(hh)
		hm.OutboundHandshakeTimer.Add(outboundRetry{vpnAddr: requestedVpnAddr, attempt: hh.attempt, confirmingIndex: hostinfo.localIndexId}, hm.config.tryInterval)
	}

	if len(hh.packetStore) > 0 {
		if f.l.Enabled(context.Background(), slog.LevelDebug) {
			hostinfo.logger(f.l).Debug("Sending stored packets", "count", len(hh.packetStore))
		}
		nb := make([]byte, 12, 12)
		out := make([]byte, mtu)
		for _, cp := range hh.packetStore {
			// TODO: use a SendBatch here. Each callback lands in
			// sendNoMetrics -> WriteTo: one syscall per cached packet,
			// where one sendmmsg could flush the whole store.
			cp.callback(cp.messageType, cp.messageSubType, hostinfo, cp.packet, nb, out)
		}
		f.cachedPacketMetrics.sent.Inc(int64(len(hh.packetStore)))
	}

	hostinfo.remotes.RefreshFromHandshake(vpnAddrs)
	f.metricHandshakes.Update(duration)

	// Don't wait for UpdateWorker
	if f.lightHouse.IsAnyLighthouseAddr(vpnAddrs) {
		f.lightHouse.TriggerUpdate()
	}
}

// validatePeerCert checks the peer certificate for self-connection and remote allow list.
// Returns the VPN addrs, whether any of them fall within one of our own VPN
// networks, and true if valid; false if rejected.
func (hm *HandshakeManager) validatePeerCert(via ViaSender, remoteCert *cert.CachedCertificate) ([]netip.Addr, bool, bool) {
	f := hm.f
	vpnNetworks := remoteCert.Certificate.Networks()

	// The cert package rejects host certs with no networks at parse time, so
	// reaching this state would mean an invariant was bypassed elsewhere.
	// Refuse explicitly so downstream code (which indexes vpnAddrs[0]) can't
	// panic if that invariant ever changes.
	if len(vpnNetworks) == 0 {
		f.l.Info("No networks in certificate",
			"from", via, "cert", remoteCert)
		return nil, false, false
	}

	vpnAddrs := make([]netip.Addr, len(vpnNetworks))
	anyVpnAddrsInCommon := false

	for i, network := range vpnNetworks {
		if f.myVpnAddrsTable.Contains(network.Addr()) {
			f.l.Error("Refusing to handshake with myself",
				"vpnNetworks", vpnNetworks,
				"from", via,
				"certName", remoteCert.Certificate.Name(),
				"certVersion", remoteCert.Certificate.Version(),
				"fingerprint", remoteCert.Fingerprint,
				"issuer", remoteCert.Certificate.Issuer(),
			)
			return nil, false, false
		}
		vpnAddrs[i] = network.Addr()
		if f.myVpnNetworksTable.Contains(network.Addr()) {
			anyVpnAddrsInCommon = true
		}
	}

	if !via.IsRelayed {
		if !f.lightHouse.GetRemoteAllowList().AllowAll(vpnAddrs, via.UdpAddr.Addr()) {
			f.l.Debug("lighthouse.remote_allow_list denied incoming handshake",
				"vpnAddrs", vpnAddrs, "from", via)
			return nil, false, false
		}
	}

	return vpnAddrs, anyVpnAddrsInCommon, true
}

// sendHandshakeResponse sends a handshake response via the appropriate transport.
// cached is true when msg is a stored response being retransmitted because
// the peer's stage-1 retransmit landed (the ErrAlreadySeen path); false on a
// fresh response. in describes the msg1 it answers: a response that should
// travel as fragments but is more than the msg1's amplification budget allows
// becomes a cookie reply, and the initiator's fragmented retry with the cookie
// gets the response.
func (hm *HandshakeManager) sendHandshakeResponse(via ViaSender, msg []byte, hostinfo *HostInfo, cached bool, in msg1Info) {
	if msg == nil {
		return
	}

	f := hm.f
	subtype := header.MessageSubType(msg[1])

	// Common log fields. peerCert may be nil during intermediate
	// multi-message flows (handshake hasn't completed yet); skip the cert
	// block if so.
	logFields := []any{
		"vpnAddrs", hostinfo.vpnAddrs,
		"handshake", m{"stage": uint64(2), "style": header.SubTypeName(header.Handshake, subtype)},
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
	} else {
		logFields = append(logFields, "from", via)
	}

	now, later := [][]byte{msg}, [][]byte(nil)
	if hm.shouldFragment(len(msg), in.fragmented) {
		now, later, err = fragmentResponse(msg, hostinfo, in.budget())
		// Fragments, or a budget to fit them in, are only reached for a subtype with a fragmented form.
		fragmented, _ := header.FragmentedSubtype(subtype)
		if errors.Is(err, errOverBudget) {
			// The initiator resends msg1 with the cookie as soon as it has it, and that copy is answered with this
			// response, cached.
			key, _ := fragKeyFor(via, hostinfo.remoteIndexId)
			hm.sendCookie(via, fragmented, hostinfo.remoteIndexId, key, in.received, time.Now())
			f.l.Debug("Handshake response exceeds the amplification budget, asking the initiator to show its address", logFields...)
			return
		}
		if err != nil {
			f.l.Error("Failed to send handshake message", append(logFields, "error", err)...)
			return
		}
	}

	if via.IsRelayed {
		// We received a valid handshake on this relay, so make sure the relay
		// state reflects that, in case it had been marked Disestablished.
		hostinfo.relayState.InsertRelayTo(via.relayHI.vpnAddrs[0])
		via.relayHI.relayState.UpdateRelayForByIdxState(via.relay.LocalIndex, Established)
	}
	if err := hm.sendFragmented(now, later, send, responseRepairOwner(hostinfo)); err != nil {
		f.l.Error("Failed to send handshake message", append(logFields, "error", err)...)
		return
	}
	f.l.Info("Handshake message sent", logFields...)
}

// responseRepairOwner is the owner of the delayed repair for a responder's msg2. Where msg2 ends the handshake, as in
// IX, the responder has its tunnel before it sends msg2 and nothing later says the initiator got it, so the repair is
// wanted for as long as the tunnel lives. A responder still waiting for msg3 has no keys yet, and msg3 proves msg2
// arrived, so its repair is wanted only while the handshake is pending.
func responseRepairOwner(hostinfo *HostInfo) repairOwner {
	return repairOwner{hostinfo: hostinfo, pendingOnly: hostinfo.ConnectionState == nil}
}

// answerAlreadySeen answers a repeat of the msg1 existing answered, existing being
// the tunnel it made or a hybrid responder still waiting for msg3, arriving by
// via: the initiator retried before the response reached it. A repeat arriving
// unfragmented is checked as a new msg1 is before it gets here, a fragmented one
// recognised by answerRepeat is not, so both are held to the remote allow list
// here, which a peer's address must pass for each of its vpn addresses.
func (hm *HandshakeManager) answerAlreadySeen(via ViaSender, existing *HostInfo, in msg1Info) {
	f := hm.f
	if !via.IsRelayed && !hm.lightHouse.GetRemoteAllowList().AllowAll(existing.vpnAddrs, via.UdpAddr.Addr()) {
		f.l.Debug("lighthouse.remote_allow_list denied incoming handshake",
			"vpnAddrs", existing.vpnAddrs, "from", via)
		return
	}
	// A hybrid responder still waiting for msg3 has no tunnel to move or test yet; msg3 sets its remote.
	if existing.ConnectionState != nil && existing.SetRemoteIfPreferred(hm.mainHostMap, via) {
		f.SendMessageToVpnAddr(header.Test, header.TestRequest, existing.vpnAddrs[0], []byte(""), make([]byte, 12, 12), make([]byte, mtu))
	}
	// Resend the original response. The peer is committed to that response's
	// ephemeral keys; a freshly-built one would have different keys and break
	// the tunnel even though both sides "completed" the handshake.
	if msg := existing.HandshakePacket[handshakePacketStage2]; msg != nil {
		hm.sendHandshakeResponse(via, msg, existing, true, in)
	}
}

// handleCheckAndCompleteError handles errors from CheckAndComplete.
// This only fires from finishResponder, after the peer cert has been
// validated and ConnectionState populated, so peerCert is always non-nil
// for the cases that log it.
func (hm *HandshakeManager) handleCheckAndCompleteError(err error, existing, hostinfo *HostInfo, via ViaSender, subtype header.MessageSubType, in msg1Info) {
	f := hm.f
	peerCert := hostinfo.ConnectionState.peerCert
	hsFields := m{"stage": uint64(1), "style": header.SubTypeName(header.Handshake, subtype)}

	switch err {
	case ErrAlreadySeen:
		hm.answerAlreadySeen(via, existing, in)

	case ErrExistingHostInfo:
		f.l.Info("Handshake too old",
			"vpnAddrs", hostinfo.vpnAddrs,
			"from", via,
			"certName", peerCert.Certificate.Name(),
			"certVersion", peerCert.Certificate.Version(),
			"fingerprint", peerCert.Fingerprint,
			"issuer", peerCert.Certificate.Issuer(),
			"oldHandshakeTime", existing.lastHandshakeTime,
			"newHandshakeTime", hostinfo.lastHandshakeTime,
			"initiatorIndex", hostinfo.remoteIndexId,
			"responderIndex", hostinfo.localIndexId,
			"handshake", hsFields,
		)
		f.SendMessageToVpnAddr(header.Test, header.TestRequest, hostinfo.vpnAddrs[0], []byte(""), make([]byte, 12, 12), make([]byte, mtu))

	case ErrLocalIndexCollision:
		f.l.Error("Failed to add HostInfo due to localIndex collision",
			"vpnAddrs", hostinfo.vpnAddrs,
			"from", via,
			"certName", peerCert.Certificate.Name(),
			"certVersion", peerCert.Certificate.Version(),
			"fingerprint", peerCert.Fingerprint,
			"issuer", peerCert.Certificate.Issuer(),
			"localIndex", hostinfo.localIndexId,
			"initiatorIndex", hostinfo.remoteIndexId,
			"responderIndex", hostinfo.localIndexId,
			"handshake", hsFields,
		)

	default:
		f.l.Error("Failed to add HostInfo to HostMap",
			"vpnAddrs", hostinfo.vpnAddrs,
			"from", via,
			"error", err,
			"certName", peerCert.Certificate.Name(),
			"certVersion", peerCert.Certificate.Version(),
			"fingerprint", peerCert.Fingerprint,
			"issuer", peerCert.Certificate.Issuer(),
			"initiatorIndex", hostinfo.remoteIndexId,
			"responderIndex", hostinfo.localIndexId,
			"handshake", hsFields,
		)
	}
}

// certVerifier returns a CertVerifier that validates certs against the current CA pool.
func (hm *HandshakeManager) certVerifier() handshake.CertVerifier {
	return func(c cert.Certificate) (*cert.CachedCertificate, error) {
		return hm.f.pki.GetCAPool().VerifyCertificate(time.Now(), c)
	}
}
