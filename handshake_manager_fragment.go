package nebula

import (
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha512"
	"encoding/binary"
	"errors"
	"fmt"
	"net/netip"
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

	// maxFragSlots is how many concurrent fragmented continuation messages (by FragID) an initiator handshake reassembles.
	maxFragSlots = 2
)

// fragTransport holds the fragment transport state embedded independently in
// each handshake manager (ixHandshakeManager and hybridHandshakeManager).
type fragTransport struct {
	// frag holds the fragment settings, swapped on reload.
	frag atomic.Pointer[fragmentConfig]
	// stopped is set when Run returns; delayed repairs send nothing once it is.
	stopped atomic.Bool
	// fragTable reassembles msg1 fragments from senders not yet authenticated, and tracks repeat pacing.
	fragTable *fragment.Table[fragKey, fragSource]
	// cookies asks senders to validate their address under load or before a big answer.
	cookies *fragCookies
}

// fragPeerState holds per-initiator fragment reassembly and cookie state embedded in HandshakeHostInfo.
type fragPeerState struct {
	fragSlots      [maxFragSlots]fragSlot // Incoming msg2/msg4 fragments being reassembled, keyed by FragID
	cookieResendAt time.Time              // Last immediate resend prompted by a cookie reply
}

// outboundMessage is an initiator's current handshake message, kept for retries.
// A first message has sendOnReturnPath == nil and is broadcast to all known remotes
// and relays. Any later message (hybrid msg3) is bound to the path the peer answered on.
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

// useFragments sets the message to be sent as fragments from now on, with localIndex, the sender's, as their FragID.
func (o *outboundMessage) useFragments(localIndex uint32) error {
	s, err := fragment.NewSender(o.msg, localIndex)
	if err != nil {
		return err
	}
	o.sender = s
	return nil
}

func (ft *fragTransport) initFragmentTransport(cfg fragmentConfig) {
	ft.frag.Store(&cfg)
	ft.fragTable = fragment.NewTable[fragKey, fragSource](fragTableConfig)
	ft.cookies = newFragCookies(time.Now())
}

func (ft *fragTransport) stopFragmentTransport() {
	ft.stopped.Store(true)
}

func (ft *fragTransport) tickFragmentTransport(now time.Time) {
	ft.fragTable.Expire(now)
	ft.cookies.tick(now)
}

// fragConfig returns the fragment settings in effect.
func (ft *fragTransport) fragConfig() *fragmentConfig {
	return ft.frag.Load()
}

// shouldFragment decides whether a handshake message goes as fragments: always or never as configured, and otherwise
// when it does not fit one packet or answers a message that came as fragments, whose sender can reassemble them. A
// message to a peer that can not reassemble goes as fragments anyway when it does not fit, since a packet that size
// would need IP fragmentation, which too many paths drop.
func (ft *fragTransport) shouldFragment(msgLen int, answeringFragments bool) bool {
	switch ft.fragConfig().mode {
	case fragmentAlways:
		return true
	case fragmentNever:
		return false
	default:
		return answeringFragments || msgLen > fragment.MaxPacketLen
	}
}

// newOutbound builds an outboundMessage for msg, transparently enabling fragmentation when required.
func (ft *fragTransport) newOutbound(msg []byte, localIndex uint32, returnPath func([]byte) error) (*outboundMessage, error) {
	o := &outboundMessage{
		msg:              msg,
		sendOnReturnPath: returnPath,
	}
	if ft.shouldFragment(len(msg), false) {
		if err := o.useFragments(localIndex); err != nil {
			return nil, err
		}
	}
	return o, nil
}

// transmitResponse sends a responder's handshake message, transparently fragmenting it and
// falling back to a cookie reply if the response would exceed the amplification budget.
func (ft *fragTransport) transmitResponse(
	hm *HandshakeManager,
	via ViaSender,
	msg []byte,
	localIndex, remoteIndex uint32,
	nextSymbol *atomic.Uint32,
	send func([]byte) error,
	in inboundInfo,
	wanted func() bool,
) (cookieSent bool, err error) {
	now, later := [][]byte{msg}, [][]byte(nil)
	if ft.shouldFragment(len(msg), in.fragmented) {
		now, later, err = fragmentResponse(msg, localIndex, nextSymbol, in.budget())
		if errors.Is(err, errOverBudget) {
			subtype := header.MessageSubType(msg[1])
			fragmented, _ := header.FragmentedSubtype(subtype)
			key, _ := fragKeyFor(via, remoteIndex)
			ft.sendCookie(hm, via, fragmented, remoteIndex, key, in.received, time.Now())
			return true, nil
		}
		if err != nil {
			return false, err
		}
	}
	return false, ft.sendFragmented(hm, now, later, send, wanted)
}

// sendFragmented sends packets to a peer: now immediately and later after the repair delay, if wanted reports true
// then (and the transport has not stopped), and counts them in the message metrics as they go out. It returns the
// first error from the immediate sends; errors from delayed sends are only logged.
func (ft *fragTransport) sendFragmented(hm *HandshakeManager, now, later [][]byte, send func([]byte) error, wanted func() bool) error {
	countSent(hm, now)
	var first error
	for _, p := range now {
		if err := send(p); err != nil && first == nil {
			first = err
		}
	}
	switch delay := ft.fragConfig().repairDelay; {
	case len(later) == 0:
		// do nothing
	case delay <= 0:
		sendRepair(hm, later, send)
	default:
		time.AfterFunc(delay, func() {
			if !ft.stopped.Load() && (wanted == nil || wanted()) {
				sendRepair(hm, later, send)
			}
		})
	}
	return first
}

// sendRepair sends and counts repair fragments; errors are only logged.
func sendRepair(hm *HandshakeManager, later [][]byte, send func([]byte) error) {
	countSent(hm, later)
	for _, p := range later {
		if err := send(p); err != nil {
			hm.l.Debug("Failed to send handshake repair fragment", "error", err)
		}
	}
}

// countSent counts handshake packets sent, by the subtype in their header; every packet of one send has the same.
func countSent(hm *HandshakeManager, pkts [][]byte) {
	if len(pkts) > 0 {
		hm.messageMetrics.Tx(header.Handshake, header.MessageSubType(pkts[0][1]), int64(len(pkts)))
	}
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

// fragTableConfig bounds the responder's reassembly of msg1 fragments from senders that have not authenticated yet.
var fragTableConfig = fragment.TableConfig{
	MaxBytes:     4 << 20,
	MaxEntries:   1024,
	MaxPerSource: 32,
	TTL:          3 * time.Second,
}

// fragSlot reassembles one incoming fragmented continuation message (msg2 for an initiator, msg3 for a hybrid responder).
type fragSlot struct {
	fragID uint32
	msgLen uint16
	a      *fragment.Assembly
}

// slotFor returns the assembly collecting fragments with fh's FragID, starting one if there is none. A peer
// never changes its FragID or MsgLen, so a fragment whose MsgLen disagrees with its slot starts that slot over.
// When every slot is taken, the one holding the fewest symbols is replaced.
func (fp *fragPeerState) slotFor(fh fragment.Header) *fragment.Assembly {
	victim := -1
	for i := range fp.fragSlots {
		s := &fp.fragSlots[i]
		if s.a != nil && s.fragID == fh.FragID {
			if s.msgLen == fh.MsgLen {
				return s.a
			}
			victim = i
			break
		}
	}
	if victim < 0 {
		for i := range fp.fragSlots {
			if fp.fragSlots[i].a == nil {
				victim = i
				break
			}
		}
	}
	if victim < 0 {
		victim = 0
		for i := 1; i < len(fp.fragSlots); i++ {
			if fp.fragSlots[i].a.Stored() < fp.fragSlots[victim].a.Stored() {
				victim = i
			}
		}
	}

	a, err := fragment.NewAssembly(fh)
	if err != nil {
		return nil
	}
	fp.fragSlots[victim] = fragSlot{fragID: fh.FragID, msgLen: fh.MsgLen, a: a}
	return a
}

// dropSlot releases the slot holding a.
func (fp *fragPeerState) dropSlot(a *fragment.Assembly) {
	for i := range fp.fragSlots {
		if fp.fragSlots[i].a == a {
			fp.fragSlots[i] = fragSlot{}
		}
	}
}

// fragKey identifies one message's fragments in fragTable. stage separates
// msg1 (0) from msg3 repeats (3) sharing the same FragID in the hybrid manager.
type fragKey struct {
	addr   netip.AddrPort
	relay  uint32
	fragID uint32
	stage  uint8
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

// fragmentResponse builds a responder's msg2 as fragments, now to send immediately and later after the repair delay,
// each call offering symbols not sent before (tracked via nextSymbol), so an initiator still holding some from an
// earlier send completes sooner. budget bounds the bytes sent before the address is validated, -1 for none; a
// response that does not fit it at all returns errOverBudget.
func fragmentResponse(msg []byte, localIndex uint32, nextSymbol *atomic.Uint32, budget int) (now, later [][]byte, err error) {
	s, err := fragment.NewSender(msg, localIndex)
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
	s.SetNext(int(nextSymbol.Add(n) - n))
	return s.Attempt(repair)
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
func (ft *fragTransport) sendCookie(hm *HandshakeManager, via ViaSender, subtype header.MessageSubType, fragID uint32, key fragKey, received int, now time.Time) {
	if received < fragCookieReplyLen {
		return
	}
	send, err := hm.sendTo(via)
	if err != nil {
		hm.l.Debug("Failed to send handshake cookie", "to", via, "error", err)
		return
	}
	c := ft.cookies.make(key, now)
	reply := make([]byte, header.Len, fragCookieReplyLen)
	header.Encode(reply, header.Version, header.Handshake, subtype, fragID, fragCookieCounter)
	reply = append(reply, c[:]...)
	hm.messageMetrics.Tx(header.Handshake, subtype, 1)
	if err := send(reply); err != nil {
		hm.l.Debug("Failed to send handshake cookie", "to", via, "error", err)
	}
}
