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
	"github.com/slackhq/nebula/header"
	"github.com/slackhq/nebula/logging"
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

	fragTransport

	// curveLimiter rate limits the log of msg1s for the curve this node does not have.
	curveLimiter *ratelimit.Limiter
}

// handshakePhase tracks where a pending handshake is in its lifecycle.
type handshakePhase uint8

const (
	// phaseInit is an initiator that has not built its first message yet.
	phaseInit handshakePhase = iota
	// phaseBroadcasting is an initiator retrying msg1 across all known remotes and relays.
	phaseBroadcasting
	// phaseAwaitingPeer is an initiator retrying a later message on a bound return path.
	phaseAwaitingPeer
	// phaseConfirming is an initiator that has sent its final message (e.g., msg3 of ix_hybrid) and derived transport keys,
	// waiting for the first valid encrypted packet from the peer.
	// Until then, the tunnel stays out of mainHostMap (preserving any existing tunnel) and queued packets are held.
	phaseConfirming
	// phaseResponderWaiting is a responder waiting for the initiator's next message (e.g., msg3).
	phaseResponderWaiting
)

type HandshakeHostInfo struct {
	sync.Mutex

	startTime                 time.Time        // Time that we first started trying with this handshake
	attempt                   uint64           // Monotonic outbound attempt ID; 0 for responders
	initiatingVersionOverride cert.Version     // Optional non-default cert version for this handshake
	counter                   int64            // Number of times the current outbound message has been tried
	lastRemotes               []netip.AddrPort // Remotes sent to during the previous broadcast attempt
	lastRelays                []netip.Addr     // Relays attempted during the previous broadcast attempt
	packetStore               []*cachedPacket  // Packets buffered until the handshake completes

	hostinfo *HostInfo
	// machine is attached before hh is placed in hm.indexes and never replaced,
	// so machine.Initiator() can be read without hh.Lock.
	machine *handshake.Machine

	outbound *outboundMessage // Last message an initiator built, resent on each retry

	// confirmingCS publishes the derived ConnectionState to the RX path just before msg3 is sent,
	// after hostinfo's fields (including remoteIndexId) are populated.
	// Loading it atomically lets the RX path decrypt and confirm the responder's first packet
	// without taking hh.Lock on unauthenticated traffic or racing continueAsInitiator.
	confirmingCS atomic.Pointer[ConnectionState]

	fragPeerState
}

// phase derives the handshake's current lifecycle phase from its underlying fields
// so there is a single source of truth that cannot drift out of sync.
func (hh *HandshakeHostInfo) phase() handshakePhase {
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
	hm.initFragmentTransport(config.fragment)
	hm.curveLimiter, _ = ratelimit.New(1, time.Second)
	return hm
}

func (hm *HandshakeManager) Run(ctx context.Context) {
	defer hm.stopFragmentTransport()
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
			hm.tickFragmentTransport(now)
			hm.expirePendingResponders(now)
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

	hm.receivePacket(via, packet, h)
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

// handleMessage takes a whole handshake message, as it arrived or reassembled from fragments.
func (hm *HandshakeManager) handleMessage(via ViaSender, packet []byte, h *header.H, in inboundInfo) {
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
}

// handshakeForRetry returns the handshake that retryAttempt was scheduled for, or nil if that handshake has ended. A
// lighthouse trigger has no attempt number, and gets the handshake currently pending for the address.
func (hm *HandshakeManager) handshakeForRetry(retryAttempt outboundRetry, lighthouseTriggered bool) *HandshakeHostInfo {
	hm.RLock()
	defer hm.RUnlock()
	hh := hm.vpnIps[retryAttempt.vpnAddr]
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

// handleOutbound retries the initiator's current outbound message, or times out
// the handshake when retries are exhausted.
func (hm *HandshakeManager) handleOutbound(retryAttempt outboundRetry, lighthouseTriggered bool) {
	hh := hm.handshakeForRetry(retryAttempt, lighthouseTriggered)
	if hh == nil {
		return
	}
	hh.Lock()
	defer hh.Unlock()

	// Re-verify hh is still pending: confirmInitiator, handleConfirmingRecvError, or
	// CloseTunnel may have promoted or deleted it before we acquired hh.Lock.
	hm.RLock()
	cur := hm.vpnIps[retryAttempt.vpnAddr]
	hm.RUnlock()
	if cur != hh {
		return
	}

	if lighthouseTriggered && (hh.phase() == phaseAwaitingPeer || hh.phase() == phaseConfirming) {
		// Lighthouse triggers carry new addresses for the peer, which aren't used once bound to a return path.
		return
	}

	if hh.counter >= hm.config.retries {
		hm.timeoutHandshake(hh, retryAttempt.vpnAddr)
		return
	}

	hh.counter++

	if hh.phase() == phaseInit {
		if !hm.buildInitialPacket(hh) {
			if hh.machine != nil {
				// Failed after attaching the Machine (which cannot be replaced);
				// abandon immediately rather than spinning empty retries until timeout.
				hm.DeleteHostInfo(hh.hostinfo)
				return
			}
			hm.OutboundHandshakeTimer.Add(retryAttempt, hm.config.tryInterval*time.Duration(hh.counter))
			return
		}
	}

	switch hh.phase() {
	case phaseBroadcasting:
		hm.retryBroadcast(hh, retryAttempt, lighthouseTriggered)
	case phaseAwaitingPeer, phaseConfirming:
		hm.retryReturnPath(hh, retryAttempt)
	}
}

func (hm *HandshakeManager) timeoutHandshake(hh *HandshakeHostInfo, vpnIp netip.Addr) {
	fields := []any{
		"udpAddrs", hh.hostinfo.remotes.CopyAddrs(hm.mainHostMap.GetPreferredRanges()),
		"initiatorIndex", hh.hostinfo.localIndexId,
		"durationNs", time.Since(hh.startTime).Nanoseconds(),
	}
	if hh.machine != nil {
		fields = append(fields, "handshake", m{
			"stage": uint64(hh.machine.MessageIndex()),
			"style": header.SubTypeName(header.Handshake, hh.machine.Subtype()),
		})
	}
	if hh.phase() == phaseConfirming {
		hh.hostinfo.logger(hm.l).Info("Handshake timed out, the peer never confirmed it", fields...)
	} else {
		hh.hostinfo.logger(hm.l).Info("Handshake timed out", fields...)
	}
	hm.metricTimedOut.Inc(1)
	// A newer handshake may have already installed an active tunnel for vpnIp
	// (e.g., while a confirming handshake was still retrying); only mark the
	// ECMP gateway down if no active tunnel remains.
	if hm.mainHostMap.QueryVpnAddr(vpnIp) == nil {
		hm.ecmpGateways.markDown(vpnIp)
	}
	hm.DeleteHostInfo(hh.hostinfo)
}

// retryReturnPath resends a non-initial message over the path the peer answered on.
func (hm *HandshakeManager) retryReturnPath(hh *HandshakeHostInfo, retryAttempt outboundRetry) {
	if hm.l.Enabled(context.Background(), slog.LevelDebug) {
		hh.hostinfo.logger(hm.l).Debug("Resending handshake message, not answered yet",
			"attempts", hh.counter,
			"handshake", m{"stage": uint64(hh.machine.MessageIndex()), "style": header.SubTypeName(header.Handshake, hh.machine.Subtype())},
		)
	}
	hm.sendOutbound(hh)
	if hh.phase() == phaseConfirming {
		// If the peer already brought its tunnel up and only its first packet was lost,
		// a TestRequest prompts a TestReply.
		hm.sendTest(hh.hostinfo, header.TestRequest)
	}
	hm.OutboundHandshakeTimer.Add(retryAttempt, hm.config.tryInterval*time.Duration(hh.counter))
}

// retryBroadcast sends msg1 to every known remote address and relay for the peer.
func (hm *HandshakeManager) retryBroadcast(hh *HandshakeHostInfo, retryAttempt outboundRetry, lighthouseTriggered bool) {
	vpnIp := retryAttempt.vpnAddr
	hostinfo := hh.hostinfo

	remotes := hostinfo.remotes.CopyAddrs(hm.mainHostMap.GetPreferredRanges())
	remotesHaveChanged := !slices.Equal(remotes, hh.lastRemotes)

	// We only care about a lighthouse trigger if we have new remotes to send to.
	if lighthouseTriggered && !remotesHaveChanged {
		return
	}

	hsFields := m{
		"stage": uint64(hh.machine.MessageIndex()),
		"style": header.SubTypeName(header.Handshake, hh.outbound.wireSubtype(hh.machine.Subtype())),
	}

	hh.lastRemotes = remotes

	// Re-query the lighthouse once at attempt 5 if we only know <= 1 remote,
	// in case our initial query raced with the peer registering.
	if len(remotes) <= 1 && hh.counter == 5 {
		hm.lightHouse.QueryServer(vpnIp)
	}

	var sentTo []netip.AddrPort
	if err := hm.sendOutboundBroadcast(hh, vpnIp, func(addr netip.AddrPort, err error) {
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
		hm.OutboundHandshakeTimer.Add(retryAttempt, hm.config.tryInterval*time.Duration(hh.counter))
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
		hm.OutboundHandshakeTimer.Add(retryAttempt, hm.config.tryInterval*time.Duration(hh.counter))
	}
}

// setOutbound replaces hh's outbound message with msg, which was written in answer to a message received by via.
// answeringFragments is true if that received message arrived as fragments.
// If msg can not be sent at all, an error is returned and the outbound message is left unchanged.
func (hm *HandshakeManager) setOutbound(hh *HandshakeHostInfo, msg []byte, via ViaSender, answeringFragments bool) error {
	send, err := hm.sendTo(via)
	if err != nil {
		return err
	}
	outbound, err := hm.newOutbound(msg, hh.hostinfo.localIndexId, send, answeringFragments)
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
func (hm *HandshakeManager) sendOutbound(hh *HandshakeHostInfo) {
	if hh.outbound == nil || hh.outbound.sendOnReturnPath == nil {
		return
	}
	// When confirming, send repair fragments alongside data fragments so a lost fragment doesn't delay reassembly and responder confirmation.
	if err := hm.sendOutboundTo(hh, hh.outbound.sendOnReturnPath, hh.phase() == phaseConfirming); err != nil {
		hh.hostinfo.logger(hm.l).Debug("Failed to send handshake message", "error", err)
	}
}

// confirmInitiator promotes an unconfirmed initiator into mainHostMap and flushes its queued packets
// once a valid encrypted packet from the responder decrypts.
// It returns true if hh.hostinfo is now live in mainHostMap (promoted here or by a concurrent RX packet).
func (hm *HandshakeManager) confirmInitiator(hh *HandshakeHostInfo, via ViaSender) bool {
	hostinfo := hh.hostinfo
	hh.Lock()
	// Complete takes mainHostMap.Lock then hm.Lock, atomically verifying hh is still pending
	// and removing it from hm.vpnIps and hm.indexes before publishing to mainHostMap.
	// Once Complete returns true, no concurrent StartHandshake can append to hh.packetStore.
	if !hm.Complete(hh, hm.f) {
		hh.Unlock()
		return hm.mainHostMap.QueryIndex(hostinfo.localIndexId) == hostinfo
	}

	stored := hh.packetStore
	hh.packetStore = nil
	startTime := hh.startTime
	machine := hh.machine
	hh.Unlock()

	f := hm.f
	duration := time.Since(startTime).Nanoseconds()
	fields := []any{
		"vpnAddrs", hostinfo.vpnAddrs,
		"from", via,
		"initiatorIndex", hostinfo.localIndexId,
		"responderIndex", hostinfo.remoteIndexId,
		"durationNs", duration,
		"sentCachedPackets", len(stored),
	}
	if cs := hostinfo.ConnectionState; cs != nil && cs.peerCert != nil {
		remoteCert := cs.peerCert
		fields = append(fields,
			"certName", remoteCert.Certificate.Name(),
			"certVersion", remoteCert.Certificate.Version(),
			"fingerprint", remoteCert.Fingerprint,
			"issuer", remoteCert.Certificate.Issuer(),
		)
	}
	if machine != nil {
		fields = append(fields, "handshake", m{
			"stage": uint64(machine.MessageIndex()),
			"style": header.SubTypeName(header.Handshake, machine.Subtype()),
		})
	}
	f.l.Info("Handshake confirmed", fields...)

	if f.lightHouse != nil {
		f.handleHostRoaming(hostinfo, via)
	}
	hm.flushPacketStore(hostinfo, stored)
	hostinfo.remotes.RefreshFromHandshake(hostinfo.vpnAddrs)
	if f.metricHandshakes != nil {
		f.metricHandshakes.Update(duration)
	}

	// Don't wait for UpdateWorker
	if f.lightHouse != nil && f.lightHouse.IsAnyLighthouseAddr(hostinfo.vpnAddrs) {
		f.lightHouse.TriggerUpdate()
	}
	return true
}

// handleConfirmingRecvError deletes a confirming initiator whose responder sent RecvError (e.g. after expiring or restarting),
// leaving any live tunnel in mainHostMap untouched.
func (hm *HandshakeManager) handleConfirmingRecvError(remoteIndex uint32, addr netip.AddrPort) bool {
	hm.RLock()
	var match *HandshakeHostInfo
	for _, hh := range hm.indexes {
		// Check confirmingCS first: its atomic Load pairs with confirmingCS.Store in continueAsInitiator, which publishes remoteIndexId.
		// Reading remoteIndexId before confirmingCS is non-nil would race with continueAsInitiator writing it under hh.Lock.
		if hh.confirmingCS.Load() == nil {
			continue
		}
		if hh.hostinfo.remoteIndexId == remoteIndex {
			match = hh
			break
		}
	}
	hm.RUnlock()
	if match == nil {
		return false
	}

	hr := match.hostinfo.GetRemote()
	if hr.IsValid() && hr != addr {
		hm.l.Info("Someone spoofing recv_errors?", "addr", addr, "hostinfoRemote", hr)
		return true
	}
	match.Lock()
	hm.DeleteHostInfo(match.hostinfo)
	match.Unlock()
	return true
}

func (hm *HandshakeManager) flushPacketStore(hostinfo *HostInfo, stored []*cachedPacket) {
	if len(stored) == 0 {
		return
	}
	f := hm.f
	if f.l.Enabled(context.Background(), slog.LevelDebug) {
		hostinfo.logger(f.l).Debug("Sending stored packets", "count", len(stored))
	}
	nb := make([]byte, 12, 12)
	out := make([]byte, mtu)
	for _, cp := range stored {
		// TODO: use a SendBatch here. Each callback lands in
		// sendNoMetrics -> WriteTo: one syscall per cached packet,
		// where one sendmmsg could flush the whole store.
		cp.callback(cp.messageType, cp.messageSubType, hostinfo, cp.packet, nb, out)
	}
	if f.cachedPacketMetrics != nil {
		f.cachedPacketMetrics.sent.Inc(int64(len(stored)))
	}
}

// sendTest sends an empty authenticated test packet under the new session keys.
// A responder sends a TestReply when it completes a handshake whose last message was the initiator's,
// proving possession of its static keys so the initiator can promote the tunnel and flush queued traffic.
// A confirming initiator sends an empty TestRequest with each retry,
// prompting another TestReply if the responder already completed and its initial TestReply was lost.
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

// confirmResponder confirms a completed responder tunnel whose pattern ended with the
// initiator's message, sending an empty TestReply immediately and scheduling two spaced
// copies at repair_delay and 3*repair_delay (10ms and 30ms by default). A later copy is
// skipped when its timer fires if the tunnel is no longer current for its index in
// mainHostMap, if anything from the initiator has already decrypted on it, or if the manager has stopped.
func (hm *HandshakeManager) confirmResponder(hostinfo *HostInfo, handshakeMessages uint64) {
	hm.sendTest(hostinfo, header.TestReply)
	delay := hm.fragConfig().repairDelay
	if delay <= 0 { //no repair delay? Blast 3 packets, they're cheap. Not my favorite solution though.
		hm.sendTest(hostinfo, header.TestReply)
		hm.sendTest(hostinfo, header.TestReply)
		return
	}
	owner := buildConfirmOwner(hostinfo, handshakeMessages)
	hm.scheduleRepair(delay, owner, func() {
		hm.sendTest(hostinfo, header.TestReply)
		hm.scheduleRepair(2*delay, owner, func() {
			hm.sendTest(hostinfo, header.TestReply)
		})
	})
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

// Complete moves a pending initiator handshake into mainHostMap once we know its localIndexId cannot collide.
// It atomically verifies hh is still pending, removes it from the pending maps, and publishes it to mainHostMap,
// returning false if hh was already removed.
// Patterns requiring responder confirmation only call Complete after a valid encrypted packet from the responder decrypts.
func (hm *HandshakeManager) Complete(hh *HandshakeHostInfo, f *Interface) bool {
	hostinfo := hh.hostinfo
	hm.mainHostMap.Lock()
	defer hm.mainHostMap.Unlock()
	hm.Lock()
	defer hm.Unlock()

	if hm.indexes[hostinfo.localIndexId] != hh {
		return false
	}

	existingRemoteIndex, found := hm.mainHostMap.RemoteIndexes[hostinfo.remoteIndexId]
	if found && existingRemoteIndex != nil {
		// We have a collision, but this can happen since we can't control
		// the remote ID. Just log about the situation as a note.
		hostinfo.logger(hm.l).Info("New host shadows existing host remoteIndex",
			"collision", existingRemoteIndex.vpnAddrs,
		)
	}

	hm.unlockedDeleteHostInfo(hostinfo)
	hm.mainHostMap.unlockedAddHostInfo(hostinfo, f)
	hm.ecmpGateways.markUp(hostinfo.vpnAddrs...)
	return true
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

func (hm *HandshakeManager) DeleteHostInfo(hostinfo *HostInfo) bool {
	hm.Lock()
	defer hm.Unlock()
	return hm.unlockedDeleteHostInfo(hostinfo)
}

// unlockedDeleteVpnAddrs removes hostinfo's handshake from the map by peer address.
func (hm *HandshakeManager) unlockedDeleteVpnAddrs(hostinfo *HostInfo) bool {
	deleted := false
	for _, addr := range hostinfo.vpnAddrs {
		if cur, ok := hm.vpnIps[addr]; ok && cur.hostinfo == hostinfo {
			delete(hm.vpnIps, addr)
			deleted = true
		}
	}

	if len(hm.vpnIps) == 0 {
		hm.vpnIps = map[netip.Addr]*HandshakeHostInfo{}
	}
	return deleted
}

func (hm *HandshakeManager) unlockedDeleteHostInfo(hostinfo *HostInfo) bool {
	deleted := hm.unlockedDeleteVpnAddrs(hostinfo)

	if cur, ok := hm.indexes[hostinfo.localIndexId]; ok && cur.hostinfo == hostinfo {
		delete(hm.indexes, hostinfo.localIndexId)
		deleted = true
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
	return deleted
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
	return time.Duration(tries*(tries+1)/2) * interval
}

// buildInitialPacket creates the initiator's first handshake message.
func (hm *HandshakeManager) buildInitialPacket(hh *HandshakeHostInfo) bool {
	if hh.machine != nil {
		// A Machine is never replaced once attached, see HandshakeHostInfo.machine.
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

	outbound, err := hm.newOutbound(msg, hh.hostinfo.localIndexId, nil, false)
	if err != nil {
		hm.f.l.Error("Failed to fragment handshake",
			"vpnAddrs", hh.hostinfo.vpnAddrs, "error", err)
		return false
	}

	// hostinfo.ConnectionState stays nil until the handshake completes in
	// continueHandshake. Pre-completion control surfaces guard with nil
	// checks; the data plane never observes a pending hostinfo.
	hh.outbound = outbound
	return true
}

// beginHandshake handles an incoming msg1 by creating a responder Machine and processing the first message.
func (hm *HandshakeManager) beginHandshake(via ViaSender, packet []byte, h *header.H, in inboundInfo) {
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
	if existing := hm.alreadyAnswered(vpnAddrs[0], packet[header.Len:]); existing != nil {
		hm.answerAlreadySeen(via, existing, in)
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
		remotes:       f.lightHouse.QueryCache(vpnAddrs),
		HandshakePacket: map[uint8][]byte{
			handshakePacketStage0: msg1,
			handshakePacketStage2: response,
		},
		relayState: RelayState{
			relays:         nil,
			relayForByAddr: map[netip.Addr]*Relay{},
			relayForByIdx:  map[uint32]*Relay{},
		},
	}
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

	if result == nil {
		// Multi-message pattern: register the pending responder before sending msg2
		// so the peer's next message (e.g., msg3) can find it.
		hh := &HandshakeHostInfo{
			hostinfo:  hostinfo,
			machine:   machine,
			startTime: time.Now(),
		}
		if existing, err := hm.registerPendingResponder(hh); err != nil {
			if errors.Is(err, ErrAlreadySeen) {
				hm.answerAlreadySeen(via, existing, in)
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
		hm.sendHandshakeResponse(via, response, hostinfo, false, in)
		return
	}

	if hm.finishResponder(via, hostinfo, result, subtype, in) {
		hm.sendHandshakeResponse(via, response, hostinfo, false, in)
	}
}

// registerPendingResponder inserts a populated responder HandshakeHostInfo into hm.indexes
// after verifying no duplicate msg1 or local index collision raced with it.
func (hm *HandshakeManager) registerPendingResponder(hh *HandshakeHostInfo) (*HostInfo, error) {
	hostinfo := hh.hostinfo
	msg1 := hostinfo.HandshakePacket[handshakePacketStage0]

	hm.mainHostMap.RLock()
	defer hm.mainHostMap.RUnlock()
	hm.Lock()
	defer hm.Unlock()

	for _, existing := range hm.mainHostMap.unlockedGetHostList(hostinfo.vpnAddrs[0]) {
		if bytes.Equal(existing.HandshakePacket[handshakePacketStage0], msg1) {
			return existing, ErrAlreadySeen
		}
	}
	for _, pending := range hm.indexes {
		if !pending.machine.Initiator() && bytes.Equal(pending.hostinfo.HandshakePacket[handshakePacketStage0], msg1) {
			return pending.hostinfo, ErrAlreadySeen
		}
	}

	if existing, found := hm.mainHostMap.Indexes[hostinfo.localIndexId]; found {
		return existing, ErrLocalIndexCollision
	}
	if existing, found := hm.indexes[hostinfo.localIndexId]; found {
		return existing.hostinfo, ErrLocalIndexCollision
	}

	hm.indexes[hostinfo.localIndexId] = hh
	return nil, nil
}

// finishResponder brings up the tunnel of a handshake we answered, once its Machine is done: after msg1 for a pattern
// that ends there, after the last message for one that goes on. It reports whether the tunnel is up; when it is not,
// a conflict with a tunnel we already have, that has been dealt with. in says how the message that finished the
// handshake arrived.
func (hm *HandshakeManager) finishResponder(via ViaSender, hostinfo *HostInfo, result *handshake.Result, subtype header.MessageSubType, in inboundInfo) bool {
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
		hm.handleCheckAndCompleteError(err, existing, hostinfo, via, subtype, result.MessageIndex, in)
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
func (hm *HandshakeManager) continueHandshake(via ViaSender, hh *HandshakeHostInfo, packet []byte, fragmented bool) {
	if !hh.machine.Initiator() {
		hm.continueAsResponder(via, hh, packet, fragmented)
	} else {
		hm.continueAsInitiator(via, hh, packet, fragmented)
	}
}

// continueAsResponder feeds an incoming continuation message (e.g., msg3) to a
// pending responder and brings the tunnel up once the handshake completes.
func (hm *HandshakeManager) continueAsResponder(via ViaSender, hh *HandshakeHostInfo, packet []byte, fragmented bool) {
	hh.Lock()
	defer hh.Unlock()
	if hm.queryIndex(hh.hostinfo.localIndexId) != hh {
		return
	}

	hostinfo := hh.hostinfo
	if !via.IsRelayed {
		if !hm.f.lightHouse.GetRemoteAllowList().AllowAll(hostinfo.vpnAddrs, via.UdpAddr.Addr()) {
			hm.l.Debug("lighthouse.remote_allow_list denied incoming handshake",
				"vpnAddrs", hostinfo.vpnAddrs, "from", via)
			return
		}
	}

	response, result, err := hh.machine.ProcessPacket(nil, packet)
	if err != nil {
		if hh.machine.Failed() {
			hm.l.Warn("Failed to process handshake packet, abandoning",
				"vpnAddrs", hostinfo.vpnAddrs, "from", via, "error", err)
			hm.DeleteHostInfo(hostinfo)
		} else {
			hm.l.Debug("Failed to process handshake packet",
				"vpnAddrs", hostinfo.vpnAddrs, "from", via, "error", err)
		}
		return
	}
	if result == nil {
		if response != nil {
			hm.sendHandshakeResponse(via, response, hostinfo, false, inboundInfo{fragmented: fragmented, validated: true})
		}
		return
	}

	defer hm.DeleteHostInfo(hostinfo)

	// The initiator sent this message on the path msg2 got through, so use that path.
	// If relayed, clear any direct remote learned from msg1 so traffic goes via the relay.
	if !via.IsRelayed {
		hostinfo.SetRemote(via.UdpAddr)
	} else {
		hostinfo.remote.Store(nil)
		hostinfo.relayState.InsertRelayTo(via.relayHI.vpnAddrs[0])
	}
	if !hm.finishResponder(via, hostinfo, result, hh.machine.Subtype(), inboundInfo{fragmented: fragmented, validated: true}) {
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

	// Confirm the tunnel to the initiator immediately in case there is no traffic yet,
	// with spaced follow-up copies so a single lost packet does not stall confirmation.
	if response == nil {
		hm.confirmResponder(hostinfo, result.MessageIndex)
	} else {
		hm.sendHandshakeResponse(via, response, hostinfo, false, inboundInfo{fragmented: fragmented, validated: true})
	}
}

// continueAsInitiator feeds an incoming packet to an initiator's pending handshake Machine. fragmented says the packet
// came as fragments, so its sender reads them too.
func (hm *HandshakeManager) continueAsInitiator(via ViaSender, hh *HandshakeHostInfo, packet []byte, fragmented bool) {
	f := hm.f

	hh.Lock()
	defer hh.Unlock()

	// Re-verify hh is still tracked; handleOutbound may have timed out and deleted it before we took hh.Lock.
	// While confirmingCS is nil, no other path can delete hh: handleOutbound also takes hh.Lock,
	// and handleConfirmingRecvError / tryConfirmInitiator only act once confirmingCS is published
	// (after which this function only sends msg3, logs, and returns).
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
			hm.DeleteHostInfo(hostinfo)
		} else {
			f.l.Debug("Failed to process handshake packet",
				"vpnAddrs", hostinfo.vpnAddrs, "from", via, "error", err)
		}
		return
	}

	if result == nil {
		// Pattern has more messages; promote any outgoing message to be retried on this return path.
		if response != nil {
			if err := hm.setOutbound(hh, response, via, fragmented); err != nil {
				f.l.Error("Failed to send handshake message, abandoning",
					"vpnAddrs", hostinfo.vpnAddrs, "from", via, "error", err)
				hm.DeleteHostInfo(hostinfo)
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
		hm.DeleteHostInfo(hostinfo)
		return
	}
	hostinfo.ConnectionState = cs

	remoteCert := result.RemoteCert
	if remoteCert == nil {
		f.l.Error("Handshake completed without peer certificate", "vpnAddrs", hostinfo.vpnAddrs, "from", via)
		hm.DeleteHostInfo(hostinfo)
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
	for i, network := range vpnNetworks {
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
			hm.DeleteHostInfo(hostinfo)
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

		hm.DeleteHostInfo(hostinfo)
		hm.StartHandshake(hostinfo.vpnAddrs[0], func(newHH *HandshakeHostInfo) {
			newHH.hostinfo.remotes.BlockRemote(via)
			newHH.packetStore = hh.packetStore
			hh.packetStore = []*cachedPacket{}
		})
		// Only send CloseTunnel when the responder already has a live tunnel; if response != nil,
		// we never sent our final message so the responder has no tunnel and will just expire.
		if response == nil {
			// sendCloseTunnel may take the hostmap lock, so run it outside StartHandshake's lock.
			hostinfo.vpnAddrs = vpnAddrs
			f.sendCloseTunnel(hostinfo)
		}
		return
	}

	hostinfo.vpnAddrs = vpnAddrs
	hostinfo.buildNetworks(f.myVpnNetworksTable, remoteCert.Certificate)

	if machine.NeedsConfirmation() {
		// Pattern ends with an initiator message (e.g., msg3 of ix_hybrid), so the responder has not yet proven possession of its static KEM key.
		// Keep the tunnel out of mainHostMap (preserving any existing tunnel),
		// and hold queued packets until a valid encrypted packet from the responder decrypts.
		if err := hm.setOutbound(hh, response, via, fragmented); err != nil {
			f.l.Error("Failed to send handshake message, abandoning",
				"vpnAddrs", hostinfo.vpnAddrs, "from", via, "error", err)
			hm.DeleteHostInfo(hostinfo)
			return
		}
		// Publish ConnectionState before sending msg3 so an immediate responder confirmation can decrypt without racing.
		hh.confirmingCS.Store(cs)
		hm.sendOutbound(hh)

		msg := "Handshake awaiting confirmation"
		if !anyVpnAddrsInCommon {
			msg = "Handshake awaiting confirmation, but no vpnNetworks in common."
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
		)

		// Reuse the existing OutboundHandshakeTimer entry for (vpnAddr, hh.attempt) to drive retryReturnPath; do not schedule a second one.
		return
	}

	if !hm.Complete(hh, f) {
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
		"handshake", m{"stage": uint64(machine.MessageIndex()), "style": header.SubTypeName(header.Handshake, machine.Subtype())},
		"durationNs", duration,
		"sentCachedPackets", len(hh.packetStore),
	)

	hm.flushPacketStore(hostinfo, hh.packetStore)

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
// becomes a cookie reply, and the initiator's fragmented retry with the cookie gets the response.
func (hm *HandshakeManager) sendHandshakeResponse(via ViaSender, msg []byte, hostinfo *HostInfo, cached bool, in inboundInfo) {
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

	if via.IsRelayed {
		// We received a valid handshake on this relay, so make sure the relay
		// state reflects that, in case it had been marked Disestablished.
		hostinfo.relayState.InsertRelayTo(via.relayHI.vpnAddrs[0])
		via.relayHI.relayState.UpdateRelayForByIdxState(via.relay.LocalIndex, Established)
	}
	cookieSent, err := hm.transmitResponse(via, msg, hostinfo, send, in)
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
func (hm *HandshakeManager) answerAlreadySeen(via ViaSender, existing *HostInfo, in inboundInfo) {
	f := hm.f
	if !via.IsRelayed && !hm.lightHouse.GetRemoteAllowList().AllowAll(existing.vpnAddrs, via.UdpAddr.Addr()) {
		f.l.Debug("lighthouse.remote_allow_list denied incoming handshake",
			"vpnAddrs", existing.vpnAddrs, "from", via)
		return
	}
	// A pending responder still waiting for its follow-up message has no tunnel to move or test yet.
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
func (hm *HandshakeManager) handleCheckAndCompleteError(err error, existing, hostinfo *HostInfo, via ViaSender, subtype header.MessageSubType, stage uint64, in inboundInfo) {
	f := hm.f
	peerCert := hostinfo.ConnectionState.peerCert
	hsFields := m{"stage": stage, "style": header.SubTypeName(header.Handshake, subtype)}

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

// patternOf returns the base handshake pattern for a subtype, stripping any fragment flag.
func patternOf(st header.MessageSubType) header.MessageSubType {
	if p, ok := header.FragmentedPattern(st); ok {
		return p
	}
	return st
}

// patternFor returns the handshake pattern used by certificates on curve.
func patternFor(curve cert.Curve) header.MessageSubType {
	if curve.Hybrid() {
		return header.HandshakeIXHybrid
	}
	return header.HandshakeIXPSK0
}

// answersPattern reports whether this node's curve matches the incoming msg1's pattern.
func (hm *HandshakeManager) answersPattern(via ViaSender, subtype header.MessageSubType) bool {
	cs := hm.f.pki.getCertState()
	cred := cs.GetCredential(cs.DefaultVersion())
	if cred == nil {
		return true // beginHandshake logs the missing credential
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

// alreadyAnswered returns the responder HostInfo that already answered msg1
// (either a live tunnel in mainHostMap or a pending responder in hm.indexes), or nil.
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

// expirePendingResponders drops pending responders that never received their follow-up message.
func (hm *HandshakeManager) expirePendingResponders(now time.Time) {
	hm.Lock()
	defer hm.Unlock()
	timeout := hsTimeout(hm.config.retries, hm.config.tryInterval)
	for idx, hh := range hm.indexes {
		if !hh.machine.Initiator() && now.After(hh.startTime.Add(timeout)) {
			delete(hm.indexes, idx)
		}
	}
}
