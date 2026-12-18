package nebula

import (
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha512"
	"encoding/binary"
	"errors"
	"net/netip"
	"sync"
	"sync/atomic"
	"time"

	"github.com/slackhq/nebula/config"
	"github.com/slackhq/nebula/handshake/fragment"
	"github.com/slackhq/nebula/header"
)

// KEM handshake messages (msg1, msg2, msg3) always travel as fragments: Reed-Solomon coded symbols of at most
// fragment.MaxPacketLen bytes each under header.HandshakeIX1MLKEM, so they never rely on IP fragmentation. msg4 is
// always a single 32-byte confirmation packet and is never fragmented. See handshake/fragment for the wire format.
// The handshake itself is unchanged: a fragmented message is reassembled into the packet the handshake Machine expects.

const (
	// repairDelayDivisor sets the default handshakes.repair_delay, how long repair fragments trail the data fragments,
	// as a fraction of the retry interval: 10ms at the default 100ms.
	repairDelayDivisor = 10

	// fragAmplification bounds what a responder sends in reply to an unvalidated address, as a multiple of what it
	// received from it.
	fragAmplification = 3

	// maxFragSlots is how many msg2s, each from another responder, an initiator handshake reassembles at once.
	maxFragSlots = 2
)

// handshakeFlight is the fragmented handshake message an initiator is sending until it is answered, kept for its
// retries. A first message (msg1) has no path and goes to every remote and relay the peer is known by. A later one
// (msg3) is bound to the path the peer answered on.
type handshakeFlight struct {
	sender *fragment.Sender   // produces the fragments of the message
	path   func([]byte) error // where a bound message goes, nil for a first message

	// cancelled is set once the flight is answered, replaced or given up, so repairs of it still waiting out their
	// delay are dropped.
	cancelled atomic.Bool
}

// newFlight builds an initiator's fragmented flight for msg, with localIndex as its FragID.
func newFlight(msg []byte, localIndex uint32, path func([]byte) error) (*handshakeFlight, error) {
	s, err := fragment.NewSender(msg, localIndex)
	if err != nil {
		return nil, err
	}
	return &handshakeFlight{sender: s, path: path}, nil
}

// packets returns the packets for one send: now to go at once, and later after the repair delay.
func (fl *handshakeFlight) packets() (now, later [][]byte, err error) {
	return fl.sender.Attempt(fragment.DefaultRepair(fl.sender.Layout().K))
}

func (fl *handshakeFlight) wantsRepair() bool {
	return !fl.cancelled.Load()
}

// repairOwner is what a burst of repair fragments was sent for. A burst whose owner no longer wants it when its delay
// is up is dropped unsent.
type repairOwner interface {
	wantsRepair() bool
}

// maxQueuedRepairs bounds the repair bursts waiting out their delay. Repair is an optimization, a retry brings fresh
// symbols either way, so a burst that finds the queue full is dropped.
const maxQueuedRepairs = 1024

type repairBurst struct {
	due   time.Time
	pkts  [][]byte
	send  func([]byte) error
	owner repairOwner
}

// repairQueue holds the repair fragments of every fragmented send until their delay is up. The delay is the same for
// every burst, so they come due in the order they were queued and one timer, set for the oldest, serves them all.
// HandshakeManager.Run waits on the timer and sends what is due, so nothing goes out once it has returned.
type repairQueue struct {
	mu      sync.Mutex
	bursts  []repairBurst
	timer   *time.Timer // set for bursts[0] whenever there is one
	stopped bool
}

func newRepairQueue() *repairQueue {
	t := time.NewTimer(time.Hour)
	t.Stop()
	return &repairQueue{timer: t}
}

// add queues pkts to go by send after delay, and reports whether there was room.
func (q *repairQueue) add(delay time.Duration, pkts [][]byte, send func([]byte) error, owner repairOwner) bool {
	q.mu.Lock()
	defer q.mu.Unlock()
	if q.stopped || len(q.bursts) >= maxQueuedRepairs {
		return false
	}
	q.bursts = append(q.bursts, repairBurst{due: time.Now().Add(delay), pkts: pkts, send: send, owner: owner})
	if len(q.bursts) == 1 {
		q.timer.Reset(delay)
	}
	return true
}

// take removes the bursts due by now, returns those still wanted, and sets the timer for the next one waiting.
func (q *repairQueue) take(now time.Time) []repairBurst {
	q.mu.Lock()
	defer q.mu.Unlock()
	n := 0
	for n < len(q.bursts) && !q.bursts[n].due.After(now) {
		n++
	}
	var due []repairBurst
	for _, b := range q.bursts[:n] {
		if b.owner.wantsRepair() {
			due = append(due, b)
		}
	}
	rest := copy(q.bursts, q.bursts[n:])
	clear(q.bursts[rest:])
	q.bursts = q.bursts[:rest]
	if rest > 0 {
		q.timer.Reset(q.bursts[0].due.Sub(now))
	} else {
		q.timer.Stop()
	}
	return due
}

// stop drops everything queued and turns away anything more.
func (q *repairQueue) stop() {
	q.mu.Lock()
	defer q.mu.Unlock()
	q.stopped = true
	q.bursts = nil
	q.timer.Stop()
}

func (q *repairQueue) len() int {
	q.mu.Lock()
	defer q.mu.Unlock()
	return len(q.bursts)
}

// sendTo returns a function sending a packet back the way via came: directly, or through the relay it arrived on. It
// fails when via claims a relay it does not name, so a caller that gets a function may also use via's relay.
func (m *kemHandshakeManager) sendTo(via ViaSender) (func([]byte) error, error) {
	f := m.hm.f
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

// transmit sends the packets of one send to a peer: now at once, and later after the repair delay if owner still
// wants them then. It counts them in the message metrics as they go out and returns the first error from the
// immediate sends; a repair that fails to send is only logged.
func (m *kemHandshakeManager) transmit(now, later [][]byte, send func([]byte) error, owner repairOwner) error {
	if len(now) > 0 {
		m.hm.messageMetrics.Tx(header.Handshake, header.MessageSubType(now[0][1]), int64(len(now)))
	}
	var first error
	for _, p := range now {
		if err := send(p); err != nil && first == nil {
			first = err
		}
	}
	if len(later) == 0 {
		return first
	}
	if delay := time.Duration(m.repairDelay.Load()); delay > 0 {
		m.repairs.add(delay, later, send, owner)
	} else {
		m.sendRepair(later, send)
	}
	return first
}

// sendDueRepairs sends the repair bursts whose delay is up by now.
func (m *kemHandshakeManager) sendDueRepairs(now time.Time) {
	for _, b := range m.repairs.take(now) {
		m.sendRepair(b.pkts, b.send)
	}
}

// sendRepair sends and counts repair fragments; errors are only logged.
func (m *kemHandshakeManager) sendRepair(pkts [][]byte, send func([]byte) error) {
	m.hm.messageMetrics.Tx(header.Handshake, header.MessageSubType(pkts[0][1]), int64(len(pkts)))
	for _, p := range pkts {
		if err := send(p); err != nil {
			m.hm.l.Debug("Failed to send handshake repair fragment", "error", err)
		}
	}
}

// repairDelayFrom reads handshakes.repair_delay. When unset, it follows tryInterval, the retry interval in effect.
func repairDelayFrom(c *config.C, tryInterval time.Duration) (time.Duration, error) {
	d := c.GetDuration("handshakes.repair_delay", tryInterval/repairDelayDivisor)
	if d < 0 {
		return 0, errors.New("handshakes.repair_delay must not be negative")
	}
	return d, nil
}

// fragTableConfig bounds the responder's reassembly of msg1 fragments from senders that have not authenticated yet.
var fragTableConfig = fragment.TableConfig{
	MaxBytes:     4 << 20,
	MaxEntries:   1024,
	MaxPerSource: 32,
	TTL:          3 * time.Second,
}

// fragSlot reassembles one incoming fragmented message of a pending handshake: a msg2 for an initiator, the msg3 for
// a responder.
type fragSlot struct {
	fragID uint32
	msgLen uint16
	a      *fragment.Assembly
}

// assembly returns the slot's assembly for the message fh belongs to, starting the slot over when it holds none or
// another message's.
func (s *fragSlot) assembly(fh fragment.Header) *fragment.Assembly {
	if s.a != nil && s.fragID == fh.FragID && s.msgLen == fh.MsgLen {
		return s.a
	}
	a, err := fragment.NewAssembly(fh)
	if err != nil {
		return nil
	}
	*s = fragSlot{fragID: fh.FragID, msgLen: fh.MsgLen, a: a}
	return a
}

// fragSlots reassembles the msg2s arriving for one initiator handshake, a slot for each responder answering it.
type fragSlots [maxFragSlots]fragSlot

// slotFor returns the assembly collecting fragments with fh's FragID, starting one if there is none. A peer
// never changes its FragID or MsgLen, so a fragment whose MsgLen disagrees with its slot starts that slot over.
// When every slot is taken, the one holding the fewest symbols is replaced.
func (fp *fragSlots) slotFor(fh fragment.Header) *fragment.Assembly {
	victim := -1
	for i := range fp {
		if fp[i].a != nil && fp[i].fragID == fh.FragID {
			victim = i
			break
		}
	}
	if victim < 0 {
		for i := range fp {
			if fp[i].a == nil {
				victim = i
				break
			}
		}
	}
	if victim < 0 {
		victim = 0
		for i := 1; i < len(fp); i++ {
			if fp[i].a.Stored() < fp[victim].a.Stored() {
				victim = i
			}
		}
		fp[victim] = fragSlot{}
	}
	return fp[victim].assembly(fh)
}

// dropSlot releases the slot holding a.
func (fp *fragSlots) dropSlot(a *fragment.Assembly) {
	for i := range fp {
		if fp[i].a == a {
			fp[i] = fragSlot{}
		}
	}
}

// fragKey identifies one message's fragments, by one path, in fragTable. stage separates an initiator's msg1 (0)
// from the copies of its msg3 (3), which are counted under the same FragID.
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

// reassembled turns a decoded message into the packet the handshake Machine expects: the Nebula header of one of its
// fragments written into the header.Len bytes reserved in front of the message.
func reassembled(h *header.H, pkt []byte) []byte {
	return header.Encode(pkt, header.Version, header.Handshake, h.Subtype, h.RemoteIndex, h.MessageCounter)[:len(pkt)]
}

// inboundInfo describes how an incoming msg1 arrived, for amplification budgeting and repeat detection.
type inboundInfo struct {
	validated bool   // it came by a relay, or with a valid cookie, so its address is known to receive
	received  int    // the bytes it took, which bound the answer to an address not validated
	fragID    uint32 // the sender's local index, the FragID of the fragments it came as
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
	elapsed := now.Sub(c.rotatedAt)
	if elapsed < fragCookieRotate {
		return
	}
	if elapsed >= 2*fragCookieRotate {
		_, _ = rand.Read(c.secrets[1][:])
	} else {
		c.secrets[1] = c.secrets[0]
	}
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

// sendCookie answers a msg1 with a cookie reply naming the initiator by fragID. The reply is never larger than what
// triggered it, so it reflects nothing and needs no rate limit.
func (m *kemHandshakeManager) sendCookie(via ViaSender, fragID uint32, key fragKey, received int, now time.Time) {
	if received < fragCookieReplyLen {
		return
	}
	send, err := m.sendTo(via)
	if err != nil {
		m.hm.l.Debug("Failed to send handshake cookie", "to", via, "error", err)
		return
	}
	c := m.cookies.make(key, now)
	reply := make([]byte, header.Len, fragCookieReplyLen)
	header.Encode(reply, header.Version, header.Handshake, header.HandshakeIX1MLKEM, fragID, fragCookieCounter)
	reply = append(reply, c[:]...)
	m.hm.messageMetrics.Tx(header.Handshake, header.HandshakeIX1MLKEM, 1)
	if err := send(reply); err != nil {
		m.hm.l.Debug("Failed to send handshake cookie", "to", via, "error", err)
	}
}
