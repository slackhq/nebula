package nebula

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/binary"
	"errors"
	"log/slog"
	"net/netip"
	"sync"
	"time"

	"github.com/rcrowley/go-metrics"
	"github.com/slackhq/nebula/cert"
	"github.com/slackhq/nebula/config"
	"github.com/slackhq/nebula/handshake"
	"github.com/slackhq/nebula/header"
	"github.com/slackhq/nebula/logging"
	"github.com/slackhq/nebula/ratelimit"
	"github.com/slackhq/nebula/udp"
)

const (
	DefaultHandshakeTryInterval          = time.Millisecond * 100
	DefaultHandshakeRetries              = 10
	DefaultHandshakeTriggerBuffer        = 64
	DefaultHandshakeMaxPendingResponders = 1024
	DefaultHandshakeMaxRespondersPerPeer = 8

	// maxCachedPackets is how many unsent packets we'll buffer per pending
	// handshake before dropping further ones.
	maxCachedPackets = 100
)

var (
	ErrExistingHostInfo    = errors.New("existing hostinfo")
	ErrAlreadySeen         = errors.New("already seen")
	ErrLocalIndexCollision = errors.New("local index collision")
)

// handshakeExchange holds the most recent initiator handshake message a responder
// answered (stripped of header) and the reply sent for it (including header).
// Instances are immutable once stored on a HostInfo so concurrent readers observe
// a consistent (req, resp) pair.
//
// For classical IX, this is always (msg1, msg2).
// For KEM IX1+MLKEM, a completed tunnel holds (msg3, msg4).
// Byte resp[1] carries the wire subtype so IX and KEM managers never match each
// other's exchanges when both styles run in one process.
type handshakeExchange struct {
	req  []byte
	resp []byte
}

func (e *handshakeExchange) subtype() header.MessageSubType {
	if e == nil || len(e.resp) < header.Len {
		return 0
	}
	return header.MessageSubType(e.resp[1])
}

func (i *HostInfo) setHandshakeExchange(req, resp []byte) {
	i.handshakeExchange.Store(&handshakeExchange{req: req, resp: resp})
}

var (
	defaultHandshakeConfig = HandshakeConfig{
		tryInterval:          DefaultHandshakeTryInterval,
		retries:              DefaultHandshakeRetries,
		triggerBuffer:        DefaultHandshakeTriggerBuffer,
		repairDelay:          DefaultHandshakeTryInterval / repairDelayDivisor,
		maxPendingResponders: DefaultHandshakeMaxPendingResponders,
		maxRespondersPerPeer: DefaultHandshakeMaxRespondersPerPeer,
	}
)

type HandshakeConfig struct {
	tryInterval          time.Duration
	retries              int64
	triggerBuffer        int
	repairDelay          time.Duration
	maxPendingResponders int
	maxRespondersPerPeer int

	messageMetrics *MessageMetrics
}

// HandshakeManager is the facade over the independent classical IX and KEM
// IX1+MLKEM handshake managers. Both managers can run side-by-side in one
// process (e.g. during a curve migration); incoming packets are dispatched by
// wire subtype and local index uniqueness is coordinated through pendingIndexes
// (map[uint32]any, synchronized against mainHostMap.Indexes via mainHostMap's lock).
// A pending handshake is held there under its local index by the manager that
// owns it, an *ixOutbound, a *kemInitiator or a *kemResponder.
type HandshakeManager struct {
	ix             *ixHandshakeManager
	kem            *kemHandshakeManager
	pendingIndexes sync.Map

	mainHostMap                      *HostMap
	lightHouse                       *LightHouse
	outside                          udp.Conn
	config                           HandshakeConfig
	messageMetrics                   *MessageMetrics
	metricInitiated                  metrics.Counter
	metricTimedOut                   metrics.Counter
	metricRejectedBlocklisted        metrics.Counter
	metricRejectedRespondersFull     metrics.Counter
	metricRejectedPeerRespondersFull metrics.Counter
	metricRespondersEvicted          metrics.Counter
	metricRespondersPeerEvicted      metrics.Counter
	metricRespondersExpired          metrics.Counter
	ecmpGateways                     *ecmpGateways
	f                                *Interface
	l                                *slog.Logger

	// can be used to trigger outbound handshake for the given vpnIp
	trigger chan netip.Addr

	// curveLimiter rate limits the log of msg1s for a curve this node does not have.
	curveLimiter *ratelimit.Limiter
}

// HandshakeHostInfo holds the shared outbound initiator state exposed to
// callers that attach cached packets, explicit remotes, or cert version
// overrides when starting a handshake.
type HandshakeHostInfo struct {
	sync.Mutex

	startTime                 time.Time        // Time that we first started trying with this handshake
	initiatingVersionOverride cert.Version     // Optional non-default cert version for this handshake
	counter                   int64            // Number of times the current outbound message has been tried
	lastRemotes               []netip.AddrPort // Remotes sent to during the previous broadcast attempt
	lastRelays                []netip.Addr     // Relays attempted during the previous broadcast attempt
	packetStore               []*cachedPacket  // Packets buffered until the handshake completes

	hostinfo *HostInfo
	machine  *handshake.Machine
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
		mainHostMap:                      mainHostMap,
		lightHouse:                       lightHouse,
		outside:                          outside,
		config:                           config,
		trigger:                          make(chan netip.Addr, config.triggerBuffer),
		messageMetrics:                   config.messageMetrics,
		metricInitiated:                  metrics.GetOrRegisterCounter("handshake_manager.initiated", nil),
		metricTimedOut:                   metrics.GetOrRegisterCounter("handshake_manager.timed_out", nil),
		metricRejectedBlocklisted:        metrics.GetOrRegisterCounter("handshake_manager.rejected.blocklisted", nil),
		metricRejectedRespondersFull:     metrics.GetOrRegisterCounter("handshake_manager.rejected.responders_full", nil),
		metricRejectedPeerRespondersFull: metrics.GetOrRegisterCounter("handshake_manager.rejected.peer_responders_full", nil),
		metricRespondersEvicted:          metrics.GetOrRegisterCounter("handshake_manager.responders.evicted", nil),
		metricRespondersPeerEvicted:      metrics.GetOrRegisterCounter("handshake_manager.responders.peer_evicted", nil),
		metricRespondersExpired:          metrics.GetOrRegisterCounter("handshake_manager.responders.expired", nil),
		ecmpGateways:                     newECMPGateways(),
		l:                                l,
	}
	hm.curveLimiter, _ = ratelimit.New(1, time.Second)
	hm.ix = newIXHandshakeManager(hm)
	hm.kem = newKEMHandshakeManager(hm)
	return hm
}

func (hm *HandshakeManager) Run(ctx context.Context) {
	defer hm.kem.stop()
	clockSource := time.NewTicker(hm.config.tryInterval)
	defer clockSource.Stop()

	for {
		select {
		case <-ctx.Done():
			return
		case vpnIP := <-hm.trigger:
			hm.ix.handleOutbound(ixRetry{vpnAddr: vpnIP}, true)
			hm.kem.trigger(vpnIP)
		case now := <-clockSource.C:
			hm.ix.nextOutboundTimerTick(now)
			hm.kem.tick(now)
		case <-hm.kem.repairs.timer.C:
			// Repair fragments trail their data by less than a tick, so they have a timer of their own.
			hm.kem.sendDueRepairs(time.Now())
		}
	}
}

func (hm *HandshakeManager) NextOutboundHandshakeTimerTick(now time.Time) {
	hm.ix.nextOutboundTimerTick(now)
	hm.kem.nextOutboundTimerTick(now)
}

func (hm *HandshakeManager) reloadRepairDelay(c *config.C, r *config.Reload) {
	if !c.HasChanged("handshakes.repair_delay") {
		return
	}
	// handshakes.try_interval does not reload, so the default repair delay follows the one in effect.
	d, err := repairDelayFrom(c, hm.config.tryInterval)
	if err != nil {
		hm.l.Error("Failed to reload handshakes.repair_delay, keeping the previous value", "error", err)
		r.Failed()
		return
	}
	old := time.Duration(hm.kem.repairDelay.Swap(int64(d)))
	hm.l.Info("Handshake repair_delay changed", "repairDelay", d, "oldRepairDelay", old)
}

func (hm *HandshakeManager) HandleIncoming(via ViaSender, packet []byte, h *header.H) {
	// First remote allow list check before we know the vpnIp
	if !via.IsRelayed {
		if !hm.lightHouse.GetRemoteAllowList().AllowUnknownVpnAddr(via.UdpAddr.Addr()) {
			hm.l.Debug("lighthouse.remote_allow_list denied incoming handshake", "from", via)
			return
		}
	}

	switch h.Subtype {
	case header.HandshakeIXPSK0:
		if h.MessageCounter == 1 && !hm.acceptsMsg1(via, h) {
			return
		}
		hm.ix.handleIncoming(via, packet, h)

	case header.HandshakeIX1MLKEM:
		if h.MessageCounter == 1 && !hm.acceptsMsg1(via, h) {
			return
		}
		hm.kem.handleIncoming(via, packet, h)

	default:
		hm.l.Debug("dropping handshake with unsupported subtype", "from", via, "subtype", h.Subtype)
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

// useKEMOutbound reports whether new outbound handshakes should use the
// KEM manager based on the node's currently loaded default credential.
func (hm *HandshakeManager) useKEMOutbound() bool {
	if hm.f == nil || hm.f.pki == nil {
		return false
	}
	cs := hm.f.pki.getCertState()
	if cs == nil {
		return false
	}
	cred := cs.GetCredential(cs.DefaultVersion())
	return cred != nil && cred.Cert.Curve().KEM()
}

// GetOrHandshake will try to find a hostinfo with a fully formed tunnel or start a new handshake if one is not present.
// The 2nd argument will be true if the hostinfo is ready to transmit traffic.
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

// StartHandshake will ensure a handshake is currently being attempted for the provided vpn ip.
func (hm *HandshakeManager) StartHandshake(vpnAddr netip.Addr, cacheCb func(*HandshakeHostInfo)) *HostInfo {
	if hm.useKEMOutbound() {
		return hm.kem.startHandshake(vpnAddr, cacheCb)
	}
	return hm.ix.startHandshake(vpnAddr, cacheCb)
}

// maybeMarkECMPDown marks vpnIp down only if no active tunnel remains in mainHostMap
// and neither handshake manager still has an active outbound attempt for it.
func (hm *HandshakeManager) maybeMarkECMPDown(vpnIp netip.Addr) {
	if hm.mainHostMap.QueryVpnAddr(vpnIp) == nil && !hm.hasPendingVpnAddr(vpnIp) {
		hm.ecmpGateways.markDown(vpnIp)
	}
}

func (hm *HandshakeManager) relayEstablished(target, relayAddr netip.Addr, send func([]byte) error) {
	hm.ix.relayEstablished(target, relayAddr, send)
	hm.kem.relayEstablished(target, relayAddr, send)
}

func (hm *HandshakeManager) DeleteHostInfo(hostinfo *HostInfo) {
	hm.ix.deleteHostInfo(hostinfo)
	hm.kem.deleteHostInfo(hostinfo)
}

// CheckAndComplete checks for any conflicts in the main hostmap and pending
// index registry before adding hostinfo to main. If err is nil, it was added.
// Otherwise err will be:
//
// ErrAlreadySeen if we already have an entry in the hostmap that has seen the
// exact same stage-1 handshake packet
//
// ErrExistingHostInfo if we already have an entry in the hostmap for this
// VpnIp and the new handshake was older than the one we currently have
//
// ErrLocalIndexCollision if we already have an entry in the main hostmap or
// pending index registry for hostinfo.localIndexId.
func (hm *HandshakeManager) CheckAndComplete(hostinfo *HostInfo, f *Interface) (*HostInfo, error) {
	hm.mainHostMap.Lock()
	defer hm.mainHostMap.Unlock()

	return hm.unlockedCheckAndComplete(hostinfo, f, nil)
}

// unlockedCheckAndComplete performs the conflict checks and inserts hostinfo
// into mainHostMap. Callers must hold hm.mainHostMap.Lock().
// allowedPendingOwner, when non-nil, is the pending owner whose reservation of
// hostinfo.localIndexId is being promoted (a kemResponder completing on
// msg3) and does not count as a collision.
func (hm *HandshakeManager) unlockedCheckAndComplete(hostinfo *HostInfo, f *Interface, allowedPendingOwner any) (*HostInfo, error) {
	// Check if we already have a tunnel with this vpn ip
	existingHostInfo, found := hm.mainHostMap.Hosts[hostinfo.vpnAddrs[0]]
	if found && existingHostInfo != nil {
		if ex := hostinfo.handshakeExchange.Load(); ex != nil && len(ex.req) > 0 && ex.subtype() == header.HandshakeIXPSK0 {
			// Is it just a delayed IX msg1? Check every hostinfo we hold for this address.
			for _, testHostInfo := range hm.mainHostMap.unlockedGetHostList(hostinfo.vpnAddrs[0]) {
				if tex := testHostInfo.handshakeExchange.Load(); tex != nil && tex.subtype() == header.HandshakeIXPSK0 && bytes.Equal(ex.req, tex.req) {
					return testHostInfo, ErrAlreadySeen
				}
			}
		}

		// Is this a newer handshake?
		if existingHostInfo.lastHandshakeTime >= hostinfo.lastHandshakeTime && !existingHostInfo.ConnectionState.initiator {
			return existingHostInfo, ErrExistingHostInfo
		}

		existingHostInfo.logger(hm.l).Info("Taking new handshake")
	}

	if existingIndex, found := hm.mainHostMap.Indexes[hostinfo.localIndexId]; found {
		return existingIndex, ErrLocalIndexCollision
	}

	if owner, found := hm.pendingIndexes.Load(hostinfo.localIndexId); found && owner != allowedPendingOwner {
		return nil, ErrLocalIndexCollision
	}

	existingRemoteIndex, found := hm.mainHostMap.RemoteIndexes[hostinfo.remoteIndexId]
	if found && existingRemoteIndex != nil && existingRemoteIndex.vpnAddrs[0] != hostinfo.vpnAddrs[0] {
		// We have a collision, but this can happen since we can't control
		// the remote ID. Just log about the situation as a note.
		hostinfo.logger(hm.l).Info("New host shadows existing host remoteIndex",
			"collision", existingRemoteIndex.vpnAddrs,
		)
	}

	// Attach the lighthouse's live RemoteList under mainHostMap.Lock() so a
	// concurrent closeTunnel cannot evict the list before this tunnel is visible.
	lh := hm.lightHouse
	if lh == nil && f != nil {
		lh = f.lightHouse
	}
	if lh != nil {
		hostinfo.remotes = lh.QueryCache(hostinfo.vpnAddrs)
	}

	hm.mainHostMap.unlockedAddHostInfo(hostinfo, f)
	hm.ecmpGateways.markUp(hostinfo.vpnAddrs...)
	return existingHostInfo, nil
}

// copyPending returns a copy of the hostinfo of the handshake pending with vpnAddr, or nil.
func (hm *HandshakeManager) copyPending(vpnAddr netip.Addr) *ControlHostInfo {
	if ch := hm.ix.copyPending(vpnAddr); ch != nil {
		return ch
	}
	return hm.kem.copyPending(vpnAddr)
}

func (hm *HandshakeManager) QueryVpnAddr(vpnIp netip.Addr) *HostInfo {
	if hh := hm.ix.queryVpnIp(vpnIp); hh != nil {
		return hh.hostinfo
	}
	return hm.kem.pendingHostInfo(vpnIp)
}

func (hm *HandshakeManager) hasPendingVpnAddr(vpnIp netip.Addr) bool {
	return hm.QueryVpnAddr(vpnIp) != nil
}

// evictRemotesIfNotPending removes vpnAddrs from lh unless an outbound
// handshake is pending for any of them. Holding both managers' read locks
// across DeleteVpnAddrs prevents a concurrent StartHandshake from attaching
// the RemoteList just before it is evicted.
//
// Callers must hold hm.mainHostMap.Lock().
// Lock order: mainHostMap -> ix -> kem.mu -> lightHouse.
func (hm *HandshakeManager) evictRemotesIfNotPending(vpnAddrs []netip.Addr, lh *LightHouse) {
	hm.ix.RLock()
	defer hm.ix.RUnlock()
	hm.kem.mu.RLock()
	defer hm.kem.mu.RUnlock()

	for _, addr := range vpnAddrs {
		if _, ok := hm.ix.vpnIps[addr]; ok {
			return
		}
		if _, ok := hm.kem.initiators[addr]; ok {
			return
		}
	}
	lh.DeleteVpnAddrs(vpnAddrs)
}

func (hm *HandshakeManager) hasPendingIndex(index uint32) bool {
	_, ok := hm.pendingIndexes.Load(index)
	return ok
}

func (hm *HandshakeManager) QueryIndex(index uint32) *HostInfo {
	if hh := hm.ix.queryIndex(index); hh != nil {
		return hh.hostinfo
	}
	return hm.kem.indexHostInfo(index)
}

func (hm *HandshakeManager) GetPreferredRanges() []netip.Prefix {
	return hm.mainHostMap.GetPreferredRanges()
}

func (hm *HandshakeManager) ForEachVpnAddr(f controlEach) {
	hm.ix.forEachVpnAddr(f)
	hm.kem.forEachVpnAddr(f)
}

func (hm *HandshakeManager) ForEachIndex(f controlEach) {
	hm.ix.forEachIndex(f)
	hm.kem.forEachIndex(f)
}

func (hm *HandshakeManager) EmitStats() {
	hostLen := hm.ix.pendingHostsLen() + hm.kem.pendingHostsLen()
	indexLen := hm.ix.pendingIndexesLen() + hm.kem.pendingIndexesLen()
	pendingResponders := hm.kem.responders.n.Load()

	metrics.GetOrRegisterGauge("hostmap.pending.hosts", nil).Update(int64(hostLen))
	metrics.GetOrRegisterGauge("hostmap.pending.indexes", nil).Update(int64(indexLen))
	metrics.GetOrRegisterGauge("handshake_manager.pending_responders", nil).Update(int64(pendingResponders))
	hm.mainHostMap.EmitStats()
}

// Shared utility functions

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

func mLogFields(stage uint64, style header.MessageSubType) m {
	return m{"stage": stage, "style": header.SubTypeName(header.Handshake, style)}
}

// allowRemote reports whether a handshake packet from via is permitted by
// lighthouse.remote_allow_list for vpnAddrs. Relayed packets bypass the check.
func (hm *HandshakeManager) allowRemote(via ViaSender, vpnAddrs []netip.Addr) bool {
	if via.IsRelayed || hm.lightHouse.GetRemoteAllowList().AllowAll(vpnAddrs, via.UdpAddr.Addr()) {
		return true
	}
	hm.l.Debug("lighthouse.remote_allow_list denied incoming handshake",
		"vpnAddrs", vpnAddrs, "from", via)
	return false
}

// extractPeerVpnAddrs extracts the VPN addresses from remoteCert, refusing
// certificates with no networks or containing any of this node's own VPN addresses.
func (hm *HandshakeManager) extractPeerVpnAddrs(via ViaSender, remoteCert *cert.CachedCertificate, extraLog ...any) ([]netip.Addr, bool, bool) {
	f := hm.f
	vpnNetworks := remoteCert.Certificate.Networks()
	if len(vpnNetworks) == 0 {
		f.l.Info("No networks in certificate", "from", via, "cert", remoteCert)
		return nil, false, false
	}

	vpnAddrs := make([]netip.Addr, len(vpnNetworks))
	anyVpnAddrsInCommon := false
	for i, network := range vpnNetworks {
		if f.myVpnAddrsTable.Contains(network.Addr()) {
			fields := []any{
				"vpnNetworks", vpnNetworks,
				"from", via,
				"certName", remoteCert.Certificate.Name(),
				"certVersion", remoteCert.Certificate.Version(),
				"fingerprint", remoteCert.Fingerprint,
				"issuer", remoteCert.Certificate.Issuer(),
			}
			f.l.Error("Refusing to handshake with myself", append(fields, extraLog...)...)
			return nil, false, false
		}
		vpnAddrs[i] = network.Addr()
		if f.myVpnNetworksTable.Contains(network.Addr()) {
			anyVpnAddrsInCommon = true
		}
	}
	return vpnAddrs, anyVpnAddrsInCommon, true
}

// validatePeerCert checks the peer certificate for self-connection and remote allow list.
// Returns the VPN addrs, whether any of them fall within one of our own VPN
// networks, and true if valid; false if rejected.
func (hm *HandshakeManager) validatePeerCert(via ViaSender, remoteCert *cert.CachedCertificate) ([]netip.Addr, bool, bool) {
	vpnAddrs, anyVpnAddrsInCommon, ok := hm.extractPeerVpnAddrs(via, remoteCert)
	if !ok || !hm.allowRemote(via, vpnAddrs) {
		return nil, false, false
	}
	return vpnAddrs, anyVpnAddrsInCommon, true
}

// certVerifier returns a CertVerifier that validates certs against the current CA pool.
func (hm *HandshakeManager) certVerifier() handshake.CertVerifier {
	return func(c cert.Certificate) (*cert.CachedCertificate, error) {
		return hm.f.pki.GetCAPool().VerifyCertificate(time.Now(), c)
	}
}

// answersPattern reports whether this node's curve matches the incoming msg1's pattern.
func (hm *HandshakeManager) answersPattern(via ViaSender, subtype header.MessageSubType) bool {
	if hm.f == nil || hm.f.pki == nil {
		return true
	}
	cs := hm.f.pki.getCertState()
	if cs == nil {
		return true
	}
	cred := cs.GetCredential(cs.DefaultVersion())
	if cred == nil {
		return true // manager logs the missing credential
	}
	mine := header.HandshakeIXPSK0
	if cred.Cert.Curve().KEM() {
		mine = header.HandshakeIX1MLKEM
	}
	if mine == subtype {
		return true
	}
	if l, ok := logging.RateLimited(hm.l, hm.curveLimiter); ok {
		l.Info("Dropping handshake from a peer on another curve",
			"from", via,
			"style", header.SubTypeName(header.Handshake, subtype),
			"ours", header.SubTypeName(header.Handshake, mine),
			"curve", cred.Cert.Curve().String(),
		)
	}
	return false
}

// flushPacketStore drains buffered packets onto a newly completed tunnel.
func (hm *HandshakeManager) flushPacketStore(hostinfo *HostInfo, packetStore []*cachedPacket) {
	if len(packetStore) == 0 {
		return
	}
	f := hm.f
	if f.l.Enabled(context.Background(), slog.LevelDebug) {
		hostinfo.logger(f.l).Debug("Sending stored packets", "count", len(packetStore))
	}
	nb := make([]byte, 12, 12)
	out := make([]byte, mtu)
	for _, cp := range packetStore {
		// TODO: use a SendBatch here. Each callback lands in
		// sendNoMetrics -> WriteTo: one syscall per cached packet,
		// where one sendmmsg could flush the whole store.
		cp.callback(cp.messageType, cp.messageSubType, hostinfo, cp.packet, nb, out)
	}
	f.cachedPacketMetrics.sent.Inc(int64(len(packetStore)))
}

// logCheckAndCompleteError logs or handles errors from CheckAndComplete.
// When err == ErrAlreadySeen, it returns true so the caller can resend the
// cached response using its own protocol logic.
func (hm *HandshakeManager) logCheckAndCompleteError(err error, existing, hostinfo *HostInfo, via ViaSender, subtype header.MessageSubType, stage uint64) (alreadySeen bool) {
	f := hm.f
	peerCert := hostinfo.ConnectionState.peerCert
	hsFields := mLogFields(stage, subtype)

	switch err {
	case ErrAlreadySeen:
		return true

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
	return false
}

// sendHandshakeVia sends a handshake packet through a relay, with buffers sized for the packet rather than the mtu:
// an unfragmented handshake message may be bigger than one.
func (f *Interface) sendHandshakeVia(via *HostInfo, relay *Relay, p []byte) {
	out := make([]byte, header.Len+len(p)+via.ConnectionState.eKey.Overhead())
	f.SendVia(via, relay, p, make([]byte, 12), out, false, 0)
}

// newOutboundHostInfo creates the initial pending HostInfo for an outbound handshake.
func newOutboundHostInfo(vpnAddr netip.Addr, remotes *RemoteList) *HostInfo {
	return &HostInfo{
		vpnAddrs: []netip.Addr{vpnAddr},
		// Attached here so a pending hostinfo never exists without one: SetRemote dereferences
		// it, and create-tunnel -address can reach SetRemote before the handshake loop runs.
		remotes: remotes,
		relayState: RelayState{
			relays:         nil,
			relayForByAddr: map[netip.Addr]*Relay{},
			relayForByIdx:  map[uint32]*Relay{},
		},
	}
}

// selectInitVersion picks the certificate version for an outbound handshake.
func selectInitVersion(cs *CertState, override cert.Version, vpnAddrs []netip.Addr) cert.Version {
	v := cs.DefaultVersion()
	if override != cert.VersionPre1 {
		return override
	}
	if v < cert.Version2 {
		for _, a := range vpnAddrs {
			if a.Is6() {
				return cert.Version2
			}
		}
	}
	return v
}
