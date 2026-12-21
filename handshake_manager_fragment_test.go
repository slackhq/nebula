package nebula

import (
	"errors"
	"math/rand/v2"
	"net/netip"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/flynn/noise"
	"github.com/rcrowley/go-metrics"
	"github.com/slackhq/nebula/cert"
	"github.com/slackhq/nebula/cert_test"
	"github.com/slackhq/nebula/config"
	"github.com/slackhq/nebula/handshake"
	"github.com/slackhq/nebula/handshake/fragment"
	"github.com/slackhq/nebula/header"
	"github.com/slackhq/nebula/test"
	"github.com/slackhq/nebula/udp"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// fragRecordingConn captures what is written to it.
type fragRecordingConn struct {
	udp.NoopConn
	sync.Mutex
	sent  [][]byte
	addrs []netip.AddrPort
}

func (c *fragRecordingConn) WriteTo(b []byte, addr netip.AddrPort) error {
	c.Lock()
	defer c.Unlock()
	c.sent = append(c.sent, append([]byte(nil), b...))
	c.addrs = append(c.addrs, addr)
	return nil
}

func (c *fragRecordingConn) take() [][]byte {
	c.Lock()
	defer c.Unlock()
	s := c.sent
	c.sent = nil
	c.addrs = nil
	return s
}

func (c *fragRecordingConn) takeAddrs() []netip.AddrPort {
	c.Lock()
	defer c.Unlock()
	a := c.addrs
	c.sent = nil
	c.addrs = nil
	return a
}

// testMachine returns a Machine that has done nothing yet, for a pending handshake a test makes by hand.
func testMachine(t *testing.T, initiator bool) *handshake.Machine {
	t.Helper()
	ca, _, caKey, _ := cert_test.NewTestCaCert(cert.Version2, cert.Curve_CURVE25519, time.Time{}, time.Time{}, nil, nil, nil)
	c, _, rawKey, _ := cert_test.NewTestCert(cert.Version2, cert.Curve_CURVE25519, ca, caKey,
		"test", ca.NotBefore(), ca.NotAfter(), []netip.Prefix{netip.MustParsePrefix("10.0.0.1/24")}, nil, nil)
	privateKey, _, _, err := cert.UnmarshalPrivateKeyFromPEM(rawKey)
	require.NoError(t, err)
	cred, err := handshake.NewCredential(c, privateKey, noise.CipherChaChaPoly)
	require.NoError(t, err)
	machine, err := handshake.NewMachine(cert.Version2,
		func(cert.Version) *handshake.Credential { return cred },
		func(cert.Certificate) (*cert.CachedCertificate, error) {
			return nil, errors.New("not verified in this test")
		},
		func() (uint32, error) { return 1, nil }, initiator, header.HandshakeIXPSK0)
	require.NoError(t, err)
	return machine
}

func newFragTestManager(t *testing.T) (*HandshakeManager, *fragRecordingConn) {
	t.Helper()
	l := test.NewLogger()
	conn := &fragRecordingConn{}
	cfg := defaultHandshakeConfig
	// Repair fragments go out with the data ones, so a test sees a whole send at once.
	cfg.repairDelay = 0
	lh := newTestLighthouse()
	lh.remoteAllowList.Store(&RemoteAllowList{})
	hostMap := newHostMap(l)
	hostMap.preferredRanges.Store(&[]netip.Prefix{})
	hm := NewHandshakeManager(l, hostMap, lh, conn, cfg)
	ca, _, caKey, _ := cert_test.NewTestCaCert(cert.Version2, cert.Curve_CURVE25519, time.Time{}, time.Time{}, nil, nil, nil)
	c, _, keyPEM, _ := cert_test.NewTestCert(cert.Version2, cert.Curve_CURVE25519, ca, caKey, "me", time.Time{}, time.Time{}, []netip.Prefix{netip.MustParsePrefix("10.0.0.1/24")}, nil, nil)
	key, _, curve, err := cert.UnmarshalPrivateKeyFromPEM(keyPEM)
	require.NoError(t, err)
	cs, err := newCertState(cert.Version2, nil, c, false, curve, key, "aes")
	require.NoError(t, err)
	p := &PKI{}
	p.cs.Store(cs)
	hm.f = &Interface{
		ctx:              t.Context(), // a hybrid confirm's timer is dropped once the test ends
		handshakeManager: hm,
		outside:          conn,
		messageMetrics:   newMessageMetricsOnlyRecvError(),
		pki:              p,
		l:                l,
	}
	// A Test sent to a tunnel by a repeat that moves it to a preferred remote looks these up.
	hm.f.tryPromoteEvery.Store(defaultPromoteEvery)
	hm.f.reQueryEvery.Store(defaultReQueryEvery)
	t.Cleanup(hm.kem.stop)
	return hm, conn
}

// fragmentIndexes checks every packet is a fragment of the expected response and returns their symbol indexes.
func fragmentIndexes(t *testing.T, pkts [][]byte, fragID, remoteIndex uint32) []int {
	t.Helper()
	var out []int
	for _, p := range pkts {
		require.LessOrEqual(t, len(p), fragment.MaxPacketLen)
		var h header.H
		require.NoError(t, h.Parse(p))
		assert.Equal(t, header.HandshakeIX1MLKEM, h.Subtype)
		assert.Equal(t, remoteIndex, h.RemoteIndex)
		assert.Equal(t, uint64(2), h.MessageCounter)
		fh, _, err := fragment.Parse(p[header.Len:])
		require.NoError(t, err)
		assert.Equal(t, fragID, fh.FragID)
		out = append(out, int(fh.Index))
	}
	return out
}

// testMsg2 is a msg2 packet of n random bytes after its header, as the handshake Machine writes it.
func testMsg2(n int, seed uint64) []byte {
	msg := make([]byte, header.Len, header.Len+n)
	header.Encode(msg, header.Version, header.Handshake, header.HandshakeIX1MLKEM, 5, 2)
	r := rand.New(rand.NewPCG(seed, seed))
	for range n {
		msg = append(msg, byte(r.Uint32()))
	}
	return msg
}

func TestRepairDelayConfig(t *testing.T) {
	c := config.NewC(test.NewLogger())
	d, err := repairDelayFrom(c, DefaultHandshakeTryInterval)
	require.NoError(t, err)
	assert.Equal(t, 10*time.Millisecond, d, "a tenth of the default retry interval")

	d, err = repairDelayFrom(c, 300*time.Millisecond)
	require.NoError(t, err)
	assert.Equal(t, 30*time.Millisecond, d, "the default repair delay follows the retry interval")

	require.NoError(t, c.LoadString("handshakes: {repair_delay: 7ms}"))
	d, err = repairDelayFrom(c, 300*time.Millisecond)
	require.NoError(t, err)
	assert.Equal(t, 7*time.Millisecond, d, "a configured repair delay overrides it")

	require.NoError(t, c.LoadString("handshakes: {repair_delay: -1ms}"))
	_, err = repairDelayFrom(c, DefaultHandshakeTryInterval)
	require.Error(t, err)

	t.Run("reload", func(t *testing.T) {
		hm, _ := newFragTestManager(t)
		c := config.NewC(test.NewLogger())
		require.NoError(t, c.LoadString("handshakes: {repair_delay: 10ms}"))
		c.RegisterReloadCallback(hm.reloadRepairDelay)

		res := c.ReloadConfigString("handshakes: {repair_delay: 25ms}")
		require.NoError(t, res.Err)
		assert.False(t, res.Failed)
		assert.Equal(t, 25*time.Millisecond, time.Duration(hm.kem.repairDelay.Load()))

		res = c.ReloadConfigString("handshakes: {}")
		require.NoError(t, res.Err)
		assert.Equal(t, hm.config.tryInterval/repairDelayDivisor, time.Duration(hm.kem.repairDelay.Load()), "unset, it follows the retry interval in effect")

		res = c.ReloadConfigString("handshakes: {repair_delay: -1ms}")
		require.NoError(t, res.Err)
		assert.True(t, res.Failed, "a negative repair delay fails the reload")
		assert.Equal(t, hm.config.tryInterval/repairDelayDivisor, time.Duration(hm.kem.repairDelay.Load()), "and keeps what was running")
	})
}

func TestReassembledHeader(t *testing.T) {
	pkt := make([]byte, header.Len+3)
	h := &header.H{Subtype: header.HandshakeIX1MLKEM, RemoteIndex: 9, MessageCounter: 2}
	got := reassembled(h, pkt)
	var gh header.H
	require.NoError(t, gh.Parse(got))
	assert.Equal(t, header.HandshakeIX1MLKEM, gh.Subtype)
	assert.Equal(t, uint32(9), gh.RemoteIndex)
	assert.Equal(t, uint64(2), gh.MessageCounter)
	assert.Len(t, got, header.Len+3)
}

func TestFragmentResponse(t *testing.T) {
	var nextSymbol atomic.Uint32

	// A 2000 byte message is 2 symbols of 1000, so packets of 1024 bytes.
	msg := testMsg2(2000, 1)
	const pktLen = header.Len + fragment.HeaderLen + 1000

	indexes := func(budget int) []int {
		t.Helper()
		now, later, err := fragmentResponse(msg, 77, &nextSymbol, budget)
		require.NoError(t, err)
		return fragmentIndexes(t, append(now, later...), 77, 5)
	}

	t.Run("first send", func(t *testing.T) {
		assert.Equal(t, []int{0, 1, 2, 3}, indexes(-1))
	})

	t.Run("a repeat is answered at once with fresh symbols", func(t *testing.T) {
		assert.Equal(t, []int{4, 5, 6, 7}, indexes(10*pktLen))
	})

	t.Run("amplification budget trims repair", func(t *testing.T) {
		assert.Equal(t, []int{8, 9, 10}, indexes(3*pktLen))
	})

	t.Run("amplification budget below the data refuses", func(t *testing.T) {
		_, _, err := fragmentResponse(msg, 77, &nextSymbol, pktLen)
		require.ErrorIs(t, err, errOverBudget)
	})
}

// A response that should go as fragments but is more than its msg1's amplification budget allows is held back for a
// cookie reply naming the initiator.
func TestResponseOverBudgetAsksForCookie(t *testing.T) {
	hm, conn := newFragTestManager(t)
	via := ViaSender{UdpAddr: netip.MustParseAddrPort("192.0.2.1:4242")}
	msg1 := []byte("a small msg1")
	msg2 := testMsg2(4000, 2)
	pr := &kemResponder{localIndex: 77, remoteIndex: 1234, msg1: msg1, msg2: msg2}

	hm.kem.sendMsg2(via, pr, false, inboundInfo{received: 300})
	sent := conn.take()
	require.Len(t, sent, 1)
	var h header.H
	require.NoError(t, h.Parse(sent[0]))
	assert.Len(t, sent[0], fragCookieReplyLen)
	assert.Equal(t, header.HandshakeIX1MLKEM, h.Subtype)
	assert.Equal(t, uint64(fragCookieCounter), h.MessageCounter)
	assert.Equal(t, uint32(1234), h.RemoteIndex, "the reply names the initiator by its index")

	// The cookie validates the address, so the retry gets the whole response.
	hm.kem.sendMsg2(via, pr, true, inboundInfo{validated: true, received: 300})
	assert.NotEmpty(t, fragmentIndexes(t, conn.take(), 77, 5))

	// Even a small response is fragmented and held to the amplification budget.
	pr.msg2 = testMsg2(500, 3)
	hm.kem.sendMsg2(via, pr, false, inboundInfo{received: 100})
	sent = conn.take()
	require.Len(t, sent, 1)
	assert.Len(t, sent[0], fragCookieReplyLen)
}

// A responder that already answered a msg1 recognises its fragments by its pending responder, never reassembles them,
// and answers every K of them on each path with the cached response.
func TestAnswerRepeat(t *testing.T) {
	hm, conn := newFragTestManager(t)
	hm.f.pki.cs.Store(&CertState{initiatingVersion: cert.Version2})
	direct := ViaSender{UdpAddr: netip.MustParseAddrPort("192.0.2.1:4242")}
	other := ViaSender{UdpAddr: netip.MustParseAddrPort("198.51.100.1:4242")}

	msg1 := make([]byte, 3000) // K=3, 2 repair
	for i := range msg1 {
		msg1[i] = byte(i * 7)
	}
	msg2 := testMsg2(500, 4) // fits one packet, so an answer is one packet
	const initiator = 1234
	pr := &kemResponder{
		localIndex:  77,
		remoteIndex: initiator,
		vpnAddrs:    []netip.Addr{netip.MustParseAddr("10.0.0.2")},
		msg1:        msg1,
		msg2:        msg2,
	}
	addTestResponder(hm, pr)

	s, err := fragment.NewSender(testMsg1(msg1), initiator)
	require.NoError(t, err)
	attempt := func() [][]byte {
		data, repair, err := s.Attempt(fragment.DefaultRepair(s.Layout().K))
		require.NoError(t, err)
		require.Len(t, data, 3)
		require.Len(t, repair, 2)
		return append(data, repair...)
	}
	feed := func(via ViaSender, p []byte) int {
		var h header.H
		require.NoError(t, h.Parse(p))
		hm.HandleIncoming(via, p, &h)
		if len(conn.take()) > 0 {
			return 1 // an answer, the response in fragments
		}
		return 0
	}

	// The two repair fragments trailing the copy that completed msg1 are fewer than K: no answer, nothing assembled.
	trailing := attempt()[3:]
	for _, p := range trailing {
		assert.Zero(t, feed(direct, p))
	}
	assert.Zero(t, hm.kem.fragTable.Len(), "a recognised fragment is never reassembled")

	// A retry's first fragment makes K with them and is answered. Its other four make K again: the repair beyond K
	// carries into the next count, so a retry can be answered twice, one response more than needed.
	answers := 0
	for _, p := range attempt() {
		answers += feed(direct, p)
	}
	assert.Equal(t, 2, answers)

	// The same retry by another path is answered on that path, counted on its own.
	answers = 0
	for _, p := range attempt() {
		answers += feed(other, p)
	}
	assert.Equal(t, 1, answers)

	// A fragment of another message with the same FragID does not match and is reassembled.
	forged, err := fragment.NewSender(testMsg1(make([]byte, 3000)), initiator)
	require.NoError(t, err)
	data, _, err := forged.Attempt(0)
	require.NoError(t, err)
	assert.Zero(t, feed(direct, data[0]))
	assert.Equal(t, 1, hm.kem.fragTable.Len(), "a fragment that does not match is assembled")
}

// TestAnswerRepeatMigratesInProgressMsg1 verifies that when a msg1 is partially assembled on one path
// before completing on another, subsequent fragments on the first path share the same fragTable key
// (stage 0), removing the stale assembly entry and carrying over its accumulated fragment count.
func TestAnswerRepeatMigratesInProgressMsg1(t *testing.T) {
	hm, conn := newFragTestManager(t)
	hm.f.pki.cs.Store(&CertState{initiatingVersion: cert.Version2})
	other := ViaSender{UdpAddr: netip.MustParseAddrPort("192.0.2.2:4242")}

	msg1 := make([]byte, 3000)
	for i := range msg1 {
		msg1[i] = byte(i)
	}
	const initiator = 4321
	s, err := fragment.NewSender(testMsg1(msg1), initiator)
	require.NoError(t, err)
	k := s.Layout().K
	require.GreaterOrEqual(t, k, 2)

	data, _, err := s.Attempt(0)
	require.NoError(t, err)
	feed := func(p []byte) int {
		var h header.H
		require.NoError(t, h.Parse(p))
		hm.HandleIncoming(other, p, &h)
		return len(conn.take())
	}

	// Feed K-1 fragments on other before the pending responder exists: they land in fragTable.entries under stage 0.
	for _, p := range data[:k-1] {
		assert.Zero(t, feed(p))
	}
	require.Equal(t, 1, hm.kem.fragTable.Len(), "msg1 is assembling in fragTable")

	// Pending responder now answers via another path.
	pr := &kemResponder{
		localIndex:  88,
		remoteIndex: initiator,
		vpnAddrs:    []netip.Addr{netip.MustParseAddr("10.0.0.2")},
		msg1:        msg1,
		msg2:        testMsg2(500, 4),
	}
	addTestResponder(hm, pr)

	// The K-th fragment on other must match the existing stage-0 entry, remove it from fragTable.entries,
	// and immediately reach K to resend msg2.
	assert.Positive(t, feed(data[k-1]), "K-th fragment must carry over the K-1 assembling fragments and resend msg2")
	assert.Zero(t, hm.kem.fragTable.Len(), "in-progress msg1 entry must be removed from fragTable.entries on Repeat handoff")
}

// TestAnswerRepeatChecksPeer: a repeat recognised fragment by fragment is held to what an unfragmented repeat is:
// the remote allow list for the peer's vpn addresses.
func TestAnswerRepeatChecksPeer(t *testing.T) {
	hm, conn := newFragTestManager(t)
	hm.f.pki.cs.Store(&CertState{initiatingVersion: cert.Version2})
	public := ViaSender{UdpAddr: netip.MustParseAddrPort("192.0.2.1:4242")}
	denied := ViaSender{UdpAddr: netip.MustParseAddrPort("198.51.100.1:4242")}
	lan := ViaSender{UdpAddr: netip.MustParseAddrPort("172.16.0.2:4242")}

	c := config.NewC(test.NewLogger())
	require.NoError(t, c.LoadString(`lighthouse: {remote_allow_ranges: {"10.0.0.2/32": {"198.51.100.0/24": false}}}`))
	ral, err := NewRemoteAllowListFromConfig(c, "lighthouse.remote_allow_list", "lighthouse.remote_allow_ranges")
	require.NoError(t, err)
	hm.lightHouse.remoteAllowList.Store(ral)

	msg1 := make([]byte, 3000)
	const initiator = 1234
	pr := &kemResponder{
		localIndex:  77,
		remoteIndex: initiator,
		vpnAddrs:    []netip.Addr{netip.MustParseAddr("10.0.0.2")},
		msg1:        msg1,
		msg2:        testMsg2(500, 4),
		from:        public,
	}
	addTestResponder(hm, pr)

	s, err := fragment.NewSender(testMsg1(msg1), initiator)
	require.NoError(t, err)
	retry := func(via ViaSender) int {
		data, repair, err := s.Attempt(fragment.DefaultRepair(s.Layout().K))
		require.NoError(t, err)
		for _, p := range append(data, repair...) {
			var h header.H
			require.NoError(t, h.Parse(p))
			hm.HandleIncoming(via, p, &h)
		}
		return len(conn.take())
	}

	assert.Zero(t, retry(denied), "an address the allow list denies the peer gets no answer")
	assert.Zero(t, hm.kem.fragTable.Len(), "nor is its copy reassembled")
	assert.Equal(t, public.UdpAddr, pr.from.UdpAddr, "and moves nothing")

	assert.NotZero(t, retry(lan))
}

func TestFragKeyFor(t *testing.T) {
	k1, s1 := fragKeyFor(ViaSender{UdpAddr: netip.MustParseAddrPort("192.0.2.1:4242")}, 9)
	k2, s2 := fragKeyFor(ViaSender{UdpAddr: netip.MustParseAddrPort("192.0.2.1:4243")}, 9)
	assert.NotEqual(t, k1, k2, "different ports are different messages")
	assert.Equal(t, s1, s2, "but share an IPv4 /32 quota")

	_, s3 := fragKeyFor(ViaSender{UdpAddr: netip.MustParseAddrPort("[2001:db8::1]:1")}, 9)
	_, s4 := fragKeyFor(ViaSender{UdpAddr: netip.MustParseAddrPort("[2001:db8::ffff]:1")}, 9)
	assert.Equal(t, s3, s4, "an IPv6 /64 shares a quota")

	_, s5 := fragKeyFor(ViaSender{UdpAddr: netip.MustParseAddrPort("[::ffff:192.0.2.1]:1")}, 9)
	assert.Equal(t, s1, s5, "v4-mapped addresses count as IPv4")
}

func TestFragCookies(t *testing.T) {
	now := time.Unix(1000, 0)
	c := newFragCookies(now)
	key := fragKey{addr: netip.MustParseAddrPort("192.0.2.1:4242"), fragID: 9}

	cookie := c.make(key, now)
	assert.True(t, c.valid(key, cookie, now))

	for _, other := range []fragKey{
		{addr: netip.MustParseAddrPort("192.0.2.2:4242"), fragID: 9},
		{addr: netip.MustParseAddrPort("192.0.2.1:4243"), fragID: 9},
		{addr: netip.MustParseAddrPort("192.0.2.1:4242"), fragID: 10},
		{addr: netip.MustParseAddrPort("192.0.2.1:4242"), relay: 1, fragID: 9},
	} {
		assert.False(t, c.valid(other, cookie, now), "%+v", other)
	}

	now = now.Add(fragCookieRotate)
	assert.True(t, c.valid(key, cookie, now), "the previous secret is still accepted")
	assert.NotEqual(t, cookie, c.make(key, now), "new cookies come from the new secret")

	now = now.Add(fragCookieRotate)
	assert.False(t, c.valid(key, cookie, now), "two rotations retire a cookie")

	t.Run("an idle stretch still retires cookies on time", func(t *testing.T) {
		now := time.Unix(1000, 0)
		c := newFragCookies(now)
		cookie := c.make(key, now)
		// Nothing is made or checked for a long while, but the handshake manager ticks every retry interval.
		for end := now.Add(10 * fragCookieRotate); now.Before(end); now = now.Add(DefaultHandshakeTryInterval) {
			c.tick(now)
		}
		assert.False(t, c.valid(key, cookie, now))
	})

	t.Run("a jump of two or more rotations without intermediate ticks retires cookies", func(t *testing.T) {
		now := time.Unix(1000, 0)
		c := newFragCookies(now)
		cookie := c.make(key, now)
		assert.True(t, c.valid(key, cookie, now))

		// No ticks in between: both secrets must be replaced so the old secret is not shifted into secrets[1].
		later := now.Add(2 * fragCookieRotate)
		assert.False(t, c.valid(key, cookie, later))

		fresh := c.make(key, later)
		assert.True(t, c.valid(key, fresh, later))
	})
}

// Handshake subtypes have counters of their own, while unknown or unassigned ones land in other.
func TestHandshakeMessageMetrics(t *testing.T) {
	mm := newMessageMetrics()
	count := func(name string) int64 { return metrics.GetOrRegisterCounter(name, nil).Count() }
	names := []string{
		"messages.tx.handshake_ixpsk0", "messages.tx.handshake_ix1mlkem",
		"messages.rx.handshake_ix1mlkem", "messages.tx.other",
	}
	before := map[string]int64{}
	for _, n := range names {
		before[n] = count(n)
	}

	mm.Tx(header.Handshake, header.HandshakeIX1MLKEM, 5)
	mm.Rx(header.Handshake, header.HandshakeIX1MLKEM, 3)
	mm.Tx(header.Handshake, header.HandshakeIXPSK0, 1)
	mm.Tx(header.Handshake, header.HandshakeXXPSK0, 1)
	mm.Tx(header.Handshake, 0x7f, 1)

	delta := func(n string) int64 { return count(n) - before[n] }
	assert.Equal(t, int64(5), delta("messages.tx.handshake_ix1mlkem"))
	assert.Equal(t, int64(3), delta("messages.rx.handshake_ix1mlkem"))
	assert.Equal(t, int64(1), delta("messages.tx.handshake_ixpsk0"))
	assert.Equal(t, int64(2), delta("messages.tx.other"), "subtypes without a counter, xx_psk0 among them")
}

// testMsg1 is a msg1 packet carrying msg after its header, as the handshake Machine writes it.
func testMsg1(msg []byte) []byte {
	pkt := header.Encode(make([]byte, header.Len, header.Len+len(msg)), header.Version, header.Handshake, header.HandshakeIX1MLKEM, 0, 1)
	return append(pkt, msg...)
}

// msg1Fragment builds the first fragment of a msg1, optionally with a cookie.
func msg1Fragment(t *testing.T, fragID uint32, cookie *fragment.Cookie) ([]byte, *header.H) {
	t.Helper()
	s, err := fragment.NewSender(testMsg1(make([]byte, 2000)), fragID)
	require.NoError(t, err)
	if cookie != nil {
		s.SetCookie(*cookie)
	}
	pkts, _, err := s.Attempt(0)
	require.NoError(t, err)
	var h header.H
	require.NoError(t, h.Parse(pkts[0]))
	return pkts[0], &h
}

// fillFragTable puts the responder's msg1 table at the cookie threshold.
func fillFragTable(t *testing.T, ft *kemHandshakeManager) {
	t.Helper()
	now := time.Now()
	for i := 0; ft.fragTable.Load() < fragCookieLoad; i++ {
		p, _ := msg1Fragment(t, uint32(i+1), nil)
		fh, sym, err := fragment.Parse(p[header.Len:])
		require.NoError(t, err)
		addr := netip.AddrPortFrom(netip.AddrFrom4([4]byte{198, 18, byte(i >> 8), byte(i)}), 4242)
		key, src := fragKeyFor(ViaSender{UdpAddr: addr}, fh.FragID)
		_, err = ft.fragTable.Add(key, src, now, fh, sym)
		require.NoError(t, err)
	}
}

func TestFragCookieUnderLoad(t *testing.T) {
	hm, conn := newFragTestManager(t)
	via := ViaSender{UdpAddr: netip.MustParseAddrPort("192.0.2.1:4242")}

	t.Run("no cookie needed below the threshold", func(t *testing.T) {
		p, h := msg1Fragment(t, 5000, nil)
		before := hm.kem.fragTable.Len()
		hm.kem.handleIncoming(via, p, h)
		assert.Empty(t, conn.take())
		assert.Equal(t, before+1, hm.kem.fragTable.Len())
	})

	fillFragTable(t, hm.kem)

	var cookie fragment.Cookie
	t.Run("a fragment without a cookie gets one and leaves no state", func(t *testing.T) {
		p, h := msg1Fragment(t, 7, nil)
		before := hm.kem.fragTable.Len()
		hm.kem.handleIncoming(via, p, h)
		assert.Equal(t, before, hm.kem.fragTable.Len())

		sent := conn.take()
		require.Len(t, sent, 1)
		reply := sent[0]
		require.Len(t, reply, fragCookieReplyLen)
		var rh header.H
		require.NoError(t, rh.Parse(reply))
		assert.Equal(t, header.Handshake, rh.Type)
		assert.Equal(t, header.HandshakeIX1MLKEM, rh.Subtype)
		assert.Equal(t, uint32(7), rh.RemoteIndex, "the reply names the initiator's FragID")
		assert.Equal(t, uint64(fragCookieCounter), rh.MessageCounter)
		copy(cookie[:], reply[header.Len:])
	})

	t.Run("a forged cookie gets a fresh one", func(t *testing.T) {
		bad := cookie
		bad[0] ^= 1
		p, h := msg1Fragment(t, 7, &bad)
		before := hm.kem.fragTable.Len()
		hm.kem.handleIncoming(via, p, h)
		assert.Equal(t, before, hm.kem.fragTable.Len())
		assert.Len(t, conn.take(), 1)
	})

	t.Run("the cookie gets the fragment in", func(t *testing.T) {
		p, h := msg1Fragment(t, 7, &cookie)
		before := hm.kem.fragTable.Len()
		hm.kem.handleIncoming(via, p, h)
		assert.Equal(t, before+1, hm.kem.fragTable.Len())
		assert.Empty(t, conn.take())
	})

	t.Run("a cookie is bound to its address", func(t *testing.T) {
		p, h := msg1Fragment(t, 7, &cookie)
		hm.kem.handleIncoming(ViaSender{UdpAddr: netip.MustParseAddrPort("192.0.2.99:4242")}, p, h)
		assert.Len(t, conn.take(), 1, "another address gets its own cookie instead")
	})

	t.Run("a reply never outgrows what prompted it", func(t *testing.T) {
		p, h := msg1Fragment(t, 8, nil)
		hm.kem.sendCookie(via, 8, fragKey{}, fragCookieReplyLen-1, time.Now())
		assert.Empty(t, conn.take())
		hm.kem.handleIncoming(via, p, h)
		assert.Len(t, conn.take(), 1)
	})
}

// A prefix whose quota is full, which anyone sharing it can arrange with a few junk fragments, asks for a cookie rather
// than turning every handshake from it away, and a sender with a cookie counts against a quota of its own.
func TestFragSourceQuotaAsksForCookie(t *testing.T) {
	hm, conn := newFragTestManager(t)
	via := ViaSender{UdpAddr: netip.MustParseAddrPort("192.0.2.1:4242")}

	// Junk from the rest of the /32: one fragment each of messages that never complete.
	for i := range fragTableConfig.MaxPerSource {
		p, h := msg1Fragment(t, uint32(9000+i), nil)
		hm.kem.handleIncoming(ViaSender{UdpAddr: netip.AddrPortFrom(via.UdpAddr.Addr(), uint16(5000+i))}, p, h)
	}
	require.Empty(t, conn.take(), "the junk fits the quota")
	require.Less(t, hm.kem.fragTable.Load(), fragCookieLoad, "and is nowhere near loading the table")
	full := hm.kem.fragTable.Len()

	p, h := msg1Fragment(t, 7, nil)
	hm.kem.handleIncoming(via, p, h)
	sent := conn.take()
	require.Len(t, sent, 1, "a cookie reply")
	require.Len(t, sent[0], fragCookieReplyLen)
	assert.Equal(t, full, hm.kem.fragTable.Len(), "and no state")
	var cookie fragment.Cookie
	copy(cookie[:], sent[0][header.Len:])

	p, h = msg1Fragment(t, 7, &cookie)
	hm.kem.handleIncoming(via, p, h)
	assert.Empty(t, conn.take())
	assert.Equal(t, full+1, hm.kem.fragTable.Len(), "the cookie gets it in past the full prefix")

	// The address with a cookie has a quota of its own, and once that is full nothing more is asked of it.
	for i := 1; i < fragTableConfig.MaxPerSource; i++ {
		fragID := uint32(7 + i)
		c := hm.kem.cookies.make(fragKey{addr: via.UdpAddr, fragID: fragID}, time.Now())
		p, h := msg1Fragment(t, fragID, &c)
		hm.kem.handleIncoming(via, p, h)
	}
	assert.Equal(t, full+fragTableConfig.MaxPerSource, hm.kem.fragTable.Len())
	c := hm.kem.cookies.make(fragKey{addr: via.UdpAddr, fragID: 100}, time.Now())
	p, h = msg1Fragment(t, 100, &c)
	hm.kem.handleIncoming(via, p, h)
	assert.Equal(t, full+fragTableConfig.MaxPerSource, hm.kem.fragTable.Len(), "a full address is turned away")
	assert.Empty(t, conn.take(), "without another cookie")
}

// cookieReply builds a responder's cookie reply naming index.
func cookieReply(t *testing.T, index uint32, cookie byte) ([]byte, *header.H) {
	t.Helper()
	reply := make([]byte, header.Len, fragCookieReplyLen)
	header.Encode(reply, header.Version, header.Handshake, header.HandshakeIX1MLKEM, index, fragCookieCounter)
	reply = append(reply, bytes16(cookie)...)
	var h header.H
	require.NoError(t, h.Parse(reply))
	return reply, &h
}

func TestHandleCookie(t *testing.T) {
	hm, conn := newFragTestManager(t)
	via := ViaSender{UdpAddr: netip.MustParseAddrPort("192.0.2.1:4242")}

	stage0 := make([]byte, header.Len, header.Len+600)
	header.Encode(stage0, header.Version, header.Handshake, header.HandshakeIX1MLKEM, 0, 1)
	stage0 = append(stage0, make([]byte, 600)...)
	hs := testInitiator(hm, netip.MustParseAddr("10.0.0.2"))
	hs.hostinfo.localIndexId = 99
	hs.machine = testMachine(t, true)
	hs.lastRemotes = []netip.AddrPort{via.UdpAddr}
	hs.phase = kemAwaitMsg2
	fl, err := newFlight(stage0, 99, nil)
	require.NoError(t, err)
	hs.flight = fl
	addTestInitiator(hm, hs)

	reply, h := cookieReply(t, 99, 0xab)
	hm.kem.handleIncoming(via, reply, h)
	sent := conn.take()
	require.NotEmpty(t, sent, "an immediate resend")
	for _, p := range sent {
		var ph header.H
		require.NoError(t, ph.Parse(p))
		assert.Equal(t, header.HandshakeIX1MLKEM, ph.Subtype)
		assert.Equal(t, uint64(1), ph.MessageCounter)
		fh, _, err := fragment.Parse(p[header.Len:])
		require.NoError(t, err)
		assert.True(t, fh.HasCookie())
		assert.Equal(t, fragment.Cookie(bytes16(0xab)), fh.Cookie)
		assert.Equal(t, uint32(99), fh.FragID, "named by the initiator's index, as the cookie is")
	}

	hm.kem.handleIncoming(via, reply, h)
	assert.Empty(t, conn.take(), "one immediate resend a try")

	t.Run("the next try may resend at once again", func(t *testing.T) {
		hs.counter++
		hm.kem.handleIncoming(via, reply, h)
		assert.NotEmpty(t, conn.take())
	})

	t.Run("replies for other indexes are ignored", func(t *testing.T) {
		other, oh := cookieReply(t, 98, 0xab)
		hs.cookieTry = -1
		hm.kem.handleIncoming(via, other, oh)
		assert.Empty(t, conn.take())
	})

	t.Run("a reply of the wrong size is ignored", func(t *testing.T) {
		hs.cookieTry = -1
		hm.kem.handleIncoming(via, reply[:len(reply)-1], h)
		assert.Empty(t, conn.take())
	})

	t.Run("a reply from an address the attempt was not sent to only sets the cookie", func(t *testing.T) {
		// Anyone who knows the index can forge a reply, so its source may be a victim's address.
		elsewhere := ViaSender{UdpAddr: netip.MustParseAddrPort("198.51.100.7:4242")}
		forged, fh := cookieReply(t, 99, 0xcd)
		hs.cookieTry = -1
		hm.kem.handleIncoming(elsewhere, forged, fh)
		assert.Empty(t, conn.take(), "no resend to it")

		// The cookie still rides on the next attempt.
		now, later, err := hs.flight.packets()
		require.NoError(t, err)
		fragH, _, err := fragment.Parse(append(now, later...)[0][header.Len:])
		require.NoError(t, err)
		assert.Equal(t, fragment.Cookie(bytes16(0xcd)), fragH.Cookie)
	})

	t.Run("only msg1 is asked for a cookie", func(t *testing.T) {
		hs.cookieTry = -1
		hs.phase = kemAwaitMsg4
		again, ah := cookieReply(t, 99, 0xef)
		hm.kem.handleIncoming(via, again, ah)
		assert.Empty(t, conn.take())
	})
}

func bytes16(b byte) []byte {
	out := make([]byte, 16)
	for i := range out {
		out[i] = b
	}
	return out
}

func msg2Fragments(t *testing.T, msg []byte, fragID uint32) [][]byte {
	t.Helper()
	pkt := header.Encode(make([]byte, header.Len, header.Len+len(msg)), header.Version, header.Handshake, header.HandshakeIX1MLKEM, 7, 2)
	s, err := fragment.NewSender(append(pkt, msg...), fragID)
	require.NoError(t, err)
	now, later, err := s.Attempt(fragment.DefaultRepair(s.Layout().K))
	require.NoError(t, err)
	return append(now, later...)
}

// feedMsg2 puts one packet through a handshake's slots.
func feedMsg2(t *testing.T, slots *fragSlots, p []byte) (*fragment.Assembly, fragment.Header, bool) {
	t.Helper()
	fh, sym, err := fragment.Parse(p[header.Len:])
	require.NoError(t, err)
	a := slots.slotFor(fh)
	require.NotNil(t, a)
	ready, err := a.Add(fh, sym)
	require.NoError(t, err)
	return a, fh, ready
}

func slotsUsed(slots *fragSlots) (n int, ids []uint32) {
	for _, s := range slots {
		if s.a != nil {
			n++
			ids = append(ids, s.fragID)
		}
	}
	return n, ids
}

// TestMsg2Slots interleaves two responders' msg2 bursts, the shape two hosts answering the same msg1 produce on a LAN,
// and checks each fills its own slot.
func TestMsg2Slots(t *testing.T) {
	msgB := make([]byte, 9625) // k = 9
	msgC := make([]byte, 9625)
	for i := range msgB {
		msgB[i], msgC[i] = 'b', 'c'
	}
	pktsB := msg2Fragments(t, msgB, 1001)
	pktsC := msg2Fragments(t, msgC, 2002)
	require.Len(t, pktsB, 12)

	// B0 B1 C0 B2 B3 B4 C1 C2 B5 B6 B7 B8 C3: no run of one FragID reaches nine, so a single slot emptied on every
	// change would never complete.
	order := []struct {
		fromC bool
		i     int
	}{{false, 0}, {false, 1}, {true, 0}, {false, 2}, {false, 3}, {false, 4}, {true, 1}, {true, 2}, {false, 5}, {false, 6}, {false, 7}, {false, 8}, {true, 3}}

	hh := &fragSlots{}
	var got []byte
	for n, o := range order {
		p := pktsB[o.i]
		if o.fromC {
			p = pktsC[o.i]
		}
		a, _, ready := feedMsg2(t, hh, p)
		if !ready {
			continue
		}
		require.Equal(t, 11, n, "B completes on its ninth symbol")
		msg, err := a.Decode(nil)
		require.NoError(t, err)
		got = msg
		hh.dropSlot(a)
	}
	require.Equal(t, msgB, got)

	n, ids := slotsUsed(hh)
	assert.Equal(t, 1, n)
	assert.Equal(t, []uint32{2002}, ids, "B's slot was released, C's kept")

	// C's four symbols survived B's completion, so five more finish it.
	var c *fragment.Assembly
	var ready bool
	for i := 4; i < 9; i++ {
		c, _, ready = feedMsg2(t, hh, pktsC[i])
		assert.Equal(t, i == 8, ready, "symbol %d", i)
	}
	msg, err := c.Decode(nil)
	require.NoError(t, err)
	assert.Equal(t, msgC, msg)

	t.Run("a third responder takes the slot holding the least", func(t *testing.T) {
		hh := &fragSlots{}
		feedMsg2(t, hh, pktsB[0])
		feedMsg2(t, hh, pktsB[1])
		feedMsg2(t, hh, pktsC[0])
		pktsD := msg2Fragments(t, msgC, 3003)
		d, fh, _ := feedMsg2(t, hh, pktsD[0])
		_, ids := slotsUsed(hh)
		assert.ElementsMatch(t, []uint32{1001, 3003}, ids)

		l, err := fh.Layout()
		require.NoError(t, err)
		b, _, _ := feedMsg2(t, hh, pktsB[2])
		assert.Equal(t, 3*l.SymbolSize, b.Stored(), "B kept its symbols")
		assert.Equal(t, l.SymbolSize, d.Stored())
	})

	t.Run("a different MsgLen under the same FragID starts the slot over", func(t *testing.T) {
		hh := &fragSlots{}
		feedMsg2(t, hh, pktsB[0])
		feedMsg2(t, hh, pktsB[1])
		shorter := msg2Fragments(t, msgB[:9000], 1001)
		a, fh, _ := feedMsg2(t, hh, shorter[0])
		l, err := fh.Layout()
		require.NoError(t, err)
		assert.Equal(t, l.SymbolSize, a.Stored())
		n, ids := slotsUsed(hh)
		assert.Equal(t, 1, n)
		assert.Equal(t, []uint32{1001}, ids)
	})

	// feed gives a pending handshake in phase one fragment of B's msg2, sent to index by via.
	feed := func(t *testing.T, phase kemInitiatorPhase, index uint32, via ViaSender, ignore ...netip.AddrPort) int {
		t.Helper()
		hm, _ := newFragTestManager(t)
		hs := testInitiator(hm, netip.MustParseAddr("10.0.0.2"))
		hs.hostinfo.localIndexId = 42
		hs.phase = phase
		hs.ignoredRemotes = ignore
		addTestInitiator(hm, hs)
		p := append([]byte(nil), pktsB[0]...)
		header.Encode(p, header.Version, header.Handshake, header.HandshakeIX1MLKEM, index, 2)
		var h header.H
		require.NoError(t, h.Parse(p))
		hm.HandleIncoming(via, p, &h)
		n, _ := slotsUsed(&hs.slots)
		return n
	}
	via := ViaSender{UdpAddr: netip.MustParseAddrPort("192.0.2.1:4242")}

	t.Run("a fragment for a handshake waiting for msg2 takes a slot", func(t *testing.T) {
		assert.Equal(t, 1, feed(t, kemAwaitMsg2, 42, via))
	})

	t.Run("fragments for a handshake that ended take no slot", func(t *testing.T) {
		assert.Zero(t, feed(t, kemEnded, 42, via))
	})

	t.Run("fragments arriving while awaiting msg4 take no slot", func(t *testing.T) {
		assert.Zero(t, feed(t, kemAwaitMsg4, 42, via), "msg4 is never fragmented, and a late msg2 is not wanted")
	})

	t.Run("fragments by a path the handshake ignores take no slot", func(t *testing.T) {
		assert.Zero(t, feed(t, kemAwaitMsg2, 42, via, via.UdpAddr))
	})
}

// A fragment sent to the index a handshake had before it started over finds nothing: the index is given back.
func TestStartedOverIndexFindsNothing(t *testing.T) {
	hm, _ := newFragTestManager(t)
	hs := testInitiator(hm, netip.MustParseAddr("10.0.0.2"))
	hs.hostinfo.localIndexId = 42
	hs.phase = kemAwaitMsg2
	hs.flight = &handshakeFlight{}
	addTestInitiator(hm, hs)
	flight := hs.flight

	hs.Lock()
	hm.kem.dropFlight(hs)
	hs.Unlock()
	assert.Nil(t, hm.kem.pending(42))
	assert.False(t, hm.hasPendingIndex(42))
	assert.Zero(t, hs.hostinfo.localIndexId)
	assert.Zero(t, pendingIndexes(hm))
	assert.False(t, flight.wantsRepair(), "and what was being sent is no longer repaired")
}

// A pending responder's msg2 is repaired only until the responder leaves the table: msg3 proves msg2 arrived, and
// one that expired or made room has no use for it.
func TestResponderRepairOwner(t *testing.T) {
	hm, _ := newFragTestManager(t)

	waiting := &kemResponder{localIndex: 2, remoteIndex: 9}
	assert.False(t, waiting.wantsRepair(), "not before it is in the table")
	addTestResponder(hm, waiting)
	assert.True(t, waiting.wantsRepair(), "responder waiting for msg3")
	assert.Same(t, waiting, hm.kem.pending(2))

	hm.kem.removeResponder(waiting)
	assert.False(t, waiting.wantsRepair())
	assert.Nil(t, hm.kem.pending(2), "its index is free")
	assert.Zero(t, pendingResponders(hm))
	hm.kem.removeResponder(waiting)
	assert.Zero(t, pendingResponders(hm), "removing it twice removes it once")
}

// Repair fragments wait out the repair delay in one queue and are counted when they go. A repair whose owner ended
// before then is neither sent nor counted, a full queue turns repairs away, and a stopped one holds nothing.
func TestRepairQueue(t *testing.T) {
	hm, conn := newFragTestManager(t)
	const delay = 5 * time.Millisecond
	hm.kem.repairDelay.Store(int64(delay))
	hm.messageMetrics = newMessageMetrics()
	counter := metrics.GetOrRegisterCounter("messages.tx.handshake_ix1mlkem", nil)
	pkt := header.Encode(make([]byte, header.Len), header.Version, header.Handshake, header.HandshakeIX1MLKEM, 0, 1)
	now, later := [][]byte{pkt}, [][]byte{pkt, pkt}
	send := func(p []byte) error { return conn.WriteTo(p, netip.AddrPort{}) }

	pr := &kemResponder{localIndex: 7, remoteIndex: 9}
	addTestResponder(hm, pr)

	before := counter.Count()
	require.NoError(t, hm.kem.transmit(now, later, send, pr))
	assert.Len(t, conn.take(), 1, "the data fragment goes at once")
	assert.Equal(t, int64(1), counter.Count()-before)
	assert.Equal(t, 1, hm.kem.repairs.len())

	hm.kem.sendDueRepairs(time.Now())
	assert.Empty(t, conn.take(), "the repair is not due yet")
	assert.Equal(t, 1, hm.kem.repairs.len())

	select {
	case due := <-hm.kem.repairs.timer.C:
		hm.kem.sendDueRepairs(due)
	case <-time.After(5 * time.Second):
		t.Fatal("the timer was not set for the repair")
	}
	assert.Len(t, conn.take(), 2, "the repair goes when its delay is up")
	assert.Equal(t, int64(3), counter.Count()-before, "all three are counted")
	assert.Zero(t, hm.kem.repairs.len())

	// Owned by a responder that has gone, the repair is dropped when due.
	before = counter.Count()
	gone := &kemResponder{localIndex: 8, remoteIndex: 10}
	addTestResponder(hm, gone)
	require.NoError(t, hm.kem.transmit(now, later, send, gone))
	require.NoError(t, hm.kem.transmit(now, later, send, pr))
	hm.kem.removeResponder(gone)
	assert.Len(t, conn.take(), 2)
	hm.kem.sendDueRepairs(time.Now().Add(delay))
	assert.Len(t, conn.take(), 2, "only the repair still wanted goes")
	assert.Equal(t, int64(4), counter.Count()-before, "and only it is counted")
	assert.Zero(t, hm.kem.repairs.len())

	// With no delay the repair goes right behind the data.
	hm.kem.repairDelay.Store(0)
	require.NoError(t, hm.kem.transmit(now, later, send, pr))
	assert.Len(t, conn.take(), 3)
	assert.Zero(t, hm.kem.repairs.len())
	hm.kem.repairDelay.Store(int64(delay))

	// The queue holds so many and no more: repair is not worth unbounded memory.
	for range maxQueuedRepairs + 10 {
		require.NoError(t, hm.kem.transmit(nil, later, send, pr))
	}
	assert.Equal(t, maxQueuedRepairs, hm.kem.repairs.len())

	// Nothing waits, and nothing goes, once the manager has stopped.
	hm.kem.stop()
	assert.Zero(t, hm.kem.repairs.len())
	before = counter.Count()
	require.NoError(t, hm.kem.transmit(now, later, send, pr))
	assert.Len(t, conn.take(), 1)
	hm.kem.sendDueRepairs(time.Now().Add(time.Hour))
	assert.Empty(t, conn.take(), "repair dropped once stopped")
	assert.Equal(t, int64(1), counter.Count()-before)
}

// A relay coming up sends the pending handshake through it at once, both for IX (#2088) and for hybrid
// (as fragments when msg1 travels so), rather than leaving it to the next retry.
func TestRelayEstablished(t *testing.T) {
	hm, _ := newFragTestManager(t)
	target := netip.MustParseAddr("10.0.0.2")
	relay := netip.MustParseAddr("10.0.0.3")
	var sent [][]byte
	send := func(p []byte) error {
		sent = append(sent, p)
		return nil
	}

	// Nothing pending for target: nothing to send.
	hm.relayEstablished(target, relay, send)
	assert.Empty(t, sent)

	// IX outbound handshake (#2088): sends stage0 once ready.
	ixStage0 := make([]byte, header.Len, header.Len+600)
	header.Encode(ixStage0, header.Version, header.Handshake, header.HandshakeIXPSK0, 0, 1)
	ixStage0 = append(ixStage0, make([]byte, 600)...)
	ixHH := &ixOutbound{HandshakeHostInfo: HandshakeHostInfo{hostinfo: &HostInfo{vpnAddrs: []netip.Addr{target}, localIndexId: 99}}}
	hm.ix.vpnIps[target] = ixHH

	// Pending, but stage0 is not built yet.
	hm.relayEstablished(target, relay, send)
	assert.Empty(t, sent)

	ixHH.stage0 = ixStage0
	hm.relayEstablished(target, relay, send)
	require.Len(t, sent, 1)
	assert.Equal(t, ixStage0, sent[0])
	hm.ix.deleteOutbound(ixHH)

	// Hybrid outbound handshake: sends msg1 as fragments, and ignores new relays once bound to msg3.
	sent = nil
	hyMsg1 := make([]byte, header.Len, header.Len+600)
	header.Encode(hyMsg1, header.Version, header.Handshake, header.HandshakeIX1MLKEM, 0, 1)
	hyMsg1 = append(hyMsg1, make([]byte, 600)...)
	hy := testInitiator(hm, target)
	hy.hostinfo.localIndexId = 99
	hy.phase = kemAwaitMsg2
	fl, err := newFlight(hyMsg1, 99, nil)
	require.NoError(t, err)
	hy.flight = fl
	addTestInitiator(hm, hy)
	hm.relayEstablished(target, relay, send)
	require.NotEmpty(t, sent)
	for _, p := range sent {
		var h header.H
		require.NoError(t, h.Parse(p))
		assert.Equal(t, header.HandshakeIX1MLKEM, h.Subtype)
	}

	// A later hybrid message (msg3) is bound to the path the peer answered by, and a new relay is not that path.
	sent = nil
	hy.phase = kemAwaitMsg4
	hm.relayEstablished(target, relay, send)
	assert.Empty(t, sent)
}
