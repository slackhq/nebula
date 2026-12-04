package nebula

import (
	"errors"
	"math/rand/v2"
	"net/netip"
	"sync"
	"testing"
	"time"

	"github.com/DefinedNet/noise"
	"github.com/gaissmai/bart"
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
	sent       [][]byte
	sentByAddr map[netip.AddrPort][][]byte
}

func (c *fragRecordingConn) WriteTo(b []byte, addr netip.AddrPort) error {
	c.Lock()
	defer c.Unlock()
	cp := append([]byte(nil), b...)
	c.sent = append(c.sent, cp)
	if c.sentByAddr == nil {
		c.sentByAddr = map[netip.AddrPort][][]byte{}
	}
	c.sentByAddr[addr] = append(c.sentByAddr[addr], cp)
	return nil
}

func (c *fragRecordingConn) take() [][]byte {
	c.Lock()
	defer c.Unlock()
	s := c.sent
	c.sent = nil
	c.sentByAddr = nil
	return s
}

func (c *fragRecordingConn) takeByAddr() map[netip.AddrPort][][]byte {
	c.Lock()
	defer c.Unlock()
	m := c.sentByAddr
	c.sent = nil
	c.sentByAddr = nil
	return m
}

// testMachine returns a Machine that has done nothing yet, for a pending handshake a test makes by hand: every entry in
// hm.indexes has one, and it says which side the entry is.
func testMachine(t *testing.T, initiator bool) *handshake.Machine {
	t.Helper()
	ca, _, caKey, _ := cert_test.NewTestCaCert(cert.Version2, cert.Curve_CURVE25519, time.Time{}, time.Time{}, nil, nil, nil)
	c, _, rawKey, _ := cert_test.NewTestCert(cert.Version2, cert.Curve_CURVE25519, ca, caKey,
		"test", ca.NotBefore(), ca.NotAfter(), []netip.Prefix{netip.MustParsePrefix("10.0.0.1/24")}, nil, nil)
	privateKey, _, _, err := cert.UnmarshalPrivateKeyFromPEM(rawKey)
	require.NoError(t, err)
	certBytes, err := c.MarshalForHandshakes()
	require.NoError(t, err)
	cred, err := handshake.NewCredential(c, certBytes, privateKey,
		noise.NewCipherSuite(noise.DH25519, noise.CipherChaChaPoly, noise.HashSHA256))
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
	cfg.fragment = fragmentConfig{}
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
		assert.Equal(t, header.HandshakeIXPSK0Fragmented, h.Subtype)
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
	header.Encode(msg, header.Version, header.Handshake, header.HandshakeIXPSK0, 5, 2)
	r := rand.New(rand.NewPCG(seed, seed))
	for range n {
		msg = append(msg, byte(r.Uint32()))
	}
	return msg
}

func TestFragmentConfig(t *testing.T) {
	for s, want := range map[string]fragmentMode{"auto": fragmentAuto, "always": fragmentAlways, "never": fragmentNever} {
		c := config.NewC(test.NewLogger())
		require.NoError(t, c.LoadString("handshakes: {fragment: "+s+"}"))
		cfg, err := fragmentConfigFrom(c, DefaultHandshakeTryInterval)
		require.NoError(t, err)
		assert.Equal(t, want, cfg.mode)
		assert.Equal(t, s, cfg.mode.String())
		assert.Equal(t, 10*time.Millisecond, cfg.repairDelay, "a tenth of the default retry interval")
	}

	c := config.NewC(test.NewLogger())
	cfg, err := fragmentConfigFrom(c, DefaultHandshakeTryInterval)
	require.NoError(t, err)
	assert.Equal(t, fragmentAuto, cfg.mode, "auto by default")

	cfg, err = fragmentConfigFrom(c, 300*time.Millisecond)
	require.NoError(t, err)
	assert.Equal(t, 30*time.Millisecond, cfg.repairDelay, "the default repair delay follows the retry interval")

	require.NoError(t, c.LoadString("handshakes: {repair_delay: 7ms}"))
	cfg, err = fragmentConfigFrom(c, 300*time.Millisecond)
	require.NoError(t, err)
	assert.Equal(t, 7*time.Millisecond, cfg.repairDelay, "a configured repair delay overrides it")

	for _, bad := range []string{
		"handshakes: {fragment: sometimes}",
		"handshakes: {repair_delay: -1ms}",
	} {
		c := config.NewC(test.NewLogger())
		require.NoError(t, c.LoadString(bad))
		_, err := fragmentConfigFrom(c, DefaultHandshakeTryInterval)
		require.Error(t, err, bad)
	}

	t.Run("reload", func(t *testing.T) {
		hm, _ := newFragTestManager(t)
		c := config.NewC(test.NewLogger())
		require.NoError(t, c.LoadString("handshakes: {fragment: auto}"))
		c.RegisterReloadCallback(hm.reloadFragment)

		res := c.ReloadConfigString("handshakes: {fragment: always, repair_delay: 25ms}")
		require.NoError(t, res.Err)
		assert.False(t, res.Failed)
		assert.Equal(t, fragmentConfig{mode: fragmentAlways, repairDelay: 25 * time.Millisecond}, *hm.fragConfig())

		res = c.ReloadConfigString("handshakes: {fragment: always}")
		require.NoError(t, res.Err)
		assert.Equal(t, hm.config.tryInterval/repairDelayDivisor, hm.fragConfig().repairDelay, "unset, it follows the retry interval in effect")

		res = c.ReloadConfigString("handshakes: {fragment: always, repair_delay: -1ms}")
		require.NoError(t, res.Err)
		assert.True(t, res.Failed, "a negative repair delay fails the reload")

		res = c.ReloadConfigString("handshakes: {fragment: sometimes}")
		require.NoError(t, res.Err)
		assert.True(t, res.Failed, "a bad mode fails the reload")
		assert.Equal(t, fragmentAlways, hm.fragConfig().mode, "and keeps what was running")
	})
}

func TestShouldFragment(t *testing.T) {
	hm, _ := newFragTestManager(t)
	small, big := fragment.MaxPacketLen, fragment.MaxPacketLen+1
	for _, tc := range []struct {
		mode               fragmentMode
		msgLen             int
		answeringFragments bool
		want               bool
	}{
		{fragmentAuto, small, false, false},
		{fragmentAuto, big, false, true},
		{fragmentAuto, small, true, true},
		{fragmentAlways, small, false, true},
		{fragmentNever, big, false, false},
		{fragmentNever, small, true, false},
	} {
		hm.frag.Store(&fragmentConfig{mode: tc.mode})
		assert.Equal(t, tc.want, hm.shouldFragment(tc.msgLen, tc.answeringFragments), "%+v", tc)
	}
}

func TestReassembledIsUnfragmented(t *testing.T) {
	pkt := make([]byte, header.Len+3)
	h := &header.H{Subtype: header.HandshakeIXPSK0Fragmented, RemoteIndex: 9, MessageCounter: 2}
	got := reassembled(h, pkt)
	var gh header.H
	require.NoError(t, gh.Parse(got))
	assert.Equal(t, header.HandshakeIXPSK0, gh.Subtype, "the Machine sees the pattern it was built for")
	assert.Equal(t, uint32(9), gh.RemoteIndex)
	assert.Equal(t, uint64(2), gh.MessageCounter)
	assert.Len(t, got, header.Len+3)
}

func TestFragmentResponse(t *testing.T) {
	hostinfo := &HostInfo{localIndexId: 77}

	// A 2000 byte message is 2 symbols of 1000, so packets of 1024 bytes.
	msg := testMsg2(2000, 1)
	const pktLen = header.Len + fragment.HeaderLen + 1000

	indexes := func(budget int) []int {
		t.Helper()
		now, later, err := fragmentResponse(msg, hostinfo, budget)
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
		_, _, err := fragmentResponse(msg, hostinfo, pktLen)
		require.ErrorIs(t, err, errOverBudget)
	})
}

// A response that should go as fragments but is more than its msg1's amplification budget allows is held back for a
// cookie reply naming the initiator.
func TestResponseOverBudgetAsksForCookie(t *testing.T) {
	hm, conn := newFragTestManager(t)
	via := ViaSender{UdpAddr: netip.MustParseAddrPort("192.0.2.1:4242")}
	msg1 := []byte("a small msg1")
	hostinfo := &HostInfo{localIndexId: 77, remoteIndexId: 1234, HandshakePacket: map[uint8][]byte{handshakePacketStage0: msg1}, ConnectionState: &ConnectionState{}}
	msg2 := testMsg2(4000, 2)

	hm.sendHandshakeResponse(via, msg2, hostinfo, false, inboundInfo{received: 300})
	sent := conn.take()
	require.Len(t, sent, 1)
	var h header.H
	require.NoError(t, h.Parse(sent[0]))
	assert.Len(t, sent[0], fragCookieReplyLen)
	assert.Equal(t, header.HandshakeIXPSK0Fragmented, h.Subtype)
	assert.Equal(t, uint64(fragCookieCounter), h.MessageCounter)
	assert.Equal(t, uint32(1234), h.RemoteIndex, "the reply names the initiator by its index")

	// The cookie validates the address, so the retry gets the whole response.
	hm.sendHandshakeResponse(via, msg2, hostinfo, true, inboundInfo{fragmented: true, validated: true, received: 300})
	assert.NotEmpty(t, fragmentIndexes(t, conn.take(), 77, 5))

	// A response that fits one packet goes as one, whatever the budget.
	small := testMsg2(500, 3)
	hm.sendHandshakeResponse(via, small, hostinfo, false, inboundInfo{received: 10})
	sent = conn.take()
	require.Len(t, sent, 1)
	assert.Equal(t, small, sent[0])
}

// A responder that already answered a msg1 recognises its fragments by the tunnel it made, never reassembles them,
// and answers every K of them on each path with the cached response.
func TestAnswerRepeat(t *testing.T) {
	hm, conn := newFragTestManager(t)
	direct := ViaSender{UdpAddr: netip.MustParseAddrPort("192.0.2.1:4242")}
	other := ViaSender{UdpAddr: netip.MustParseAddrPort("198.51.100.1:4242")}

	msg1 := make([]byte, 3000) // K=3, 2 repair
	for i := range msg1 {
		msg1[i] = byte(i * 7)
	}
	msg2 := testMsg2(500, 4) // fits one packet, so an answer is one packet
	const initiator = 1234
	hostinfo := &HostInfo{
		localIndexId:    77,
		remoteIndexId:   initiator,
		vpnAddrs:        []netip.Addr{netip.MustParseAddr("10.0.0.2")},
		HandshakePacket: map[uint8][]byte{handshakePacketStage0: msg1, handshakePacketStage2: msg2},
		ConnectionState: &ConnectionState{},
		remotes:         NewRemoteList([]netip.Addr{netip.MustParseAddr("10.0.0.2")}, nil),
	}
	hm.mainHostMap.unlockedAddHostInfo(hostinfo, hm.f)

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
	assert.Zero(t, hm.fragTable.Len(), "a recognised fragment is never reassembled")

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
	assert.Equal(t, 1, hm.fragTable.Len(), "a fragment that does not match is assembled")
}

// TestAnswerRepeatChecksPeer: a repeat recognised fragment by fragment is held to what an unfragmented repeat is, the
// remote allow list for the peer's vpn addresses, and moves the tunnel to a preferred remote.
func TestAnswerRepeatChecksPeer(t *testing.T) {
	hm, conn := newFragTestManager(t)
	public := ViaSender{UdpAddr: netip.MustParseAddrPort("192.0.2.1:4242")}
	denied := ViaSender{UdpAddr: netip.MustParseAddrPort("198.51.100.1:4242")}
	lan := ViaSender{UdpAddr: netip.MustParseAddrPort("172.16.0.2:4242")}

	c := config.NewC(test.NewLogger())
	require.NoError(t, c.LoadString(`lighthouse: {remote_allow_ranges: {"10.0.0.2/32": {"198.51.100.0/24": false}}}`))
	ral, err := NewRemoteAllowListFromConfig(c, "lighthouse.remote_allow_list", "lighthouse.remote_allow_ranges")
	require.NoError(t, err)
	hm.lightHouse.remoteAllowList.Store(ral)
	preferred := []netip.Prefix{netip.MustParsePrefix("172.16.0.0/12")}
	hm.mainHostMap.preferredRanges.Store(&preferred)

	msg1 := make([]byte, 3000)
	const initiator = 1234
	hostinfo := &HostInfo{
		localIndexId:    77,
		remoteIndexId:   initiator,
		vpnAddrs:        []netip.Addr{netip.MustParseAddr("10.0.0.2")},
		HandshakePacket: map[uint8][]byte{handshakePacketStage0: msg1, handshakePacketStage2: testMsg2(500, 4)},
		ConnectionState: &ConnectionState{},
		remotes:         NewRemoteList([]netip.Addr{netip.MustParseAddr("10.0.0.2")}, nil),
	}
	hostinfo.SetRemote(public.UdpAddr)
	hm.mainHostMap.unlockedAddHostInfo(hostinfo, hm.f)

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
	assert.Zero(t, hm.fragTable.Len(), "nor is its copy reassembled")
	assert.Equal(t, public.UdpAddr, hostinfo.GetRemote())

	assert.NotZero(t, retry(lan))
	assert.Equal(t, lan.UdpAddr, hostinfo.GetRemote(), "a copy by a preferred path moves the tunnel to it")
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
}

// Fragmented handshake packets have counters of their own, so they neither land in other nor inflate the
// single-packet handshake counts.
func TestFragmentedMessageMetrics(t *testing.T) {
	mm := newMessageMetrics()
	count := func(name string) int64 { return metrics.GetOrRegisterCounter(name, nil).Count() }
	names := []string{
		"messages.tx.handshake_ixpsk0", "messages.tx.handshake_ixpsk0_fragmented", "messages.tx.handshake_xxpsk0_fragmented",
		"messages.rx.handshake_ixpsk0_fragmented", "messages.tx.other",
	}
	before := map[string]int64{}
	for _, n := range names {
		before[n] = count(n)
	}

	mm.Tx(header.Handshake, header.HandshakeIXPSK0Fragmented, 5)
	mm.Tx(header.Handshake, header.HandshakeXXPSK0Fragmented, 2)
	mm.Rx(header.Handshake, header.HandshakeIXPSK0Fragmented, 3)
	mm.Tx(header.Handshake, header.HandshakeIXPSK0, 1)
	mm.Tx(header.Handshake, header.HandshakeXXPSK0, 1)
	mm.Tx(header.Handshake, 0x7f, 1)

	delta := func(n string) int64 { return count(n) - before[n] }
	assert.Equal(t, int64(5), delta("messages.tx.handshake_ixpsk0_fragmented"))
	assert.Equal(t, int64(2), delta("messages.tx.handshake_xxpsk0_fragmented"))
	assert.Equal(t, int64(3), delta("messages.rx.handshake_ixpsk0_fragmented"))
	assert.Equal(t, int64(1), delta("messages.tx.handshake_ixpsk0"))
	assert.Equal(t, int64(2), delta("messages.tx.other"), "subtypes without a counter, xx_psk0 among them")
}

// testMsg1 is a msg1 packet carrying msg after its header, as the handshake Machine writes it.
func testMsg1(msg []byte) []byte {
	pkt := header.Encode(make([]byte, header.Len, header.Len+len(msg)), header.Version, header.Handshake, header.HandshakeIXPSK0, 0, 1)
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
func fillFragTable(t *testing.T, hm *HandshakeManager) {
	t.Helper()
	now := time.Now()
	for i := 0; hm.fragTable.Load() < fragCookieLoad; i++ {
		p, _ := msg1Fragment(t, uint32(i+1), nil)
		fh, sym, err := fragment.Parse(p[header.Len:])
		require.NoError(t, err)
		addr := netip.AddrPortFrom(netip.AddrFrom4([4]byte{198, 18, byte(i >> 8), byte(i)}), 4242)
		key, src := fragKeyFor(ViaSender{UdpAddr: addr}, fh.FragID)
		_, err = hm.fragTable.Add(key, src, now, fh, sym)
		require.NoError(t, err)
	}
}

func TestFragCookieUnderLoad(t *testing.T) {
	hm, conn := newFragTestManager(t)
	via := ViaSender{UdpAddr: netip.MustParseAddrPort("192.0.2.1:4242")}

	t.Run("no cookie needed below the threshold", func(t *testing.T) {
		p, h := msg1Fragment(t, 5000, nil)
		before := hm.fragTable.Len()
		hm.handleFragment(via, p, h)
		assert.Empty(t, conn.take())
		assert.Equal(t, before+1, hm.fragTable.Len())
	})

	fillFragTable(t, hm)

	var cookie fragment.Cookie
	t.Run("a fragment without a cookie gets one and leaves no state", func(t *testing.T) {
		p, h := msg1Fragment(t, 7, nil)
		before := hm.fragTable.Len()
		hm.handleFragment(via, p, h)
		assert.Equal(t, before, hm.fragTable.Len())

		sent := conn.take()
		require.Len(t, sent, 1)
		reply := sent[0]
		require.Len(t, reply, fragCookieReplyLen)
		var rh header.H
		require.NoError(t, rh.Parse(reply))
		assert.Equal(t, header.Handshake, rh.Type)
		assert.Equal(t, header.HandshakeIXPSK0Fragmented, rh.Subtype)
		assert.Equal(t, uint32(7), rh.RemoteIndex, "the reply names the initiator's FragID")
		assert.Equal(t, uint64(fragCookieCounter), rh.MessageCounter)
		copy(cookie[:], reply[header.Len:])
	})

	t.Run("a forged cookie gets a fresh one", func(t *testing.T) {
		bad := cookie
		bad[0] ^= 1
		p, h := msg1Fragment(t, 7, &bad)
		before := hm.fragTable.Len()
		hm.handleFragment(via, p, h)
		assert.Equal(t, before, hm.fragTable.Len())
		assert.Len(t, conn.take(), 1)
	})

	t.Run("the cookie gets the fragment in", func(t *testing.T) {
		p, h := msg1Fragment(t, 7, &cookie)
		before := hm.fragTable.Len()
		hm.handleFragment(via, p, h)
		assert.Equal(t, before+1, hm.fragTable.Len())
		assert.Empty(t, conn.take())
	})

	t.Run("a cookie is bound to its address", func(t *testing.T) {
		p, h := msg1Fragment(t, 7, &cookie)
		hm.handleFragment(ViaSender{UdpAddr: netip.MustParseAddrPort("192.0.2.99:4242")}, p, h)
		assert.Len(t, conn.take(), 1, "another address gets its own cookie instead")
	})

	t.Run("a reply never outgrows what prompted it", func(t *testing.T) {
		p, h := msg1Fragment(t, 8, nil)
		hm.sendCookie(via, header.HandshakeIXPSK0, 8, fragKey{}, fragCookieReplyLen-1, time.Now())
		assert.Empty(t, conn.take())
		hm.handleFragment(via, p, h)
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
		hm.handleFragment(ViaSender{UdpAddr: netip.AddrPortFrom(via.UdpAddr.Addr(), uint16(5000+i))}, p, h)
	}
	require.Empty(t, conn.take(), "the junk fits the quota")
	require.Less(t, hm.fragTable.Load(), fragCookieLoad, "and is nowhere near loading the table")
	full := hm.fragTable.Len()

	p, h := msg1Fragment(t, 7, nil)
	hm.handleFragment(via, p, h)
	sent := conn.take()
	require.Len(t, sent, 1, "a cookie reply")
	require.Len(t, sent[0], fragCookieReplyLen)
	assert.Equal(t, full, hm.fragTable.Len(), "and no state")
	var cookie fragment.Cookie
	copy(cookie[:], sent[0][header.Len:])

	p, h = msg1Fragment(t, 7, &cookie)
	hm.handleFragment(via, p, h)
	assert.Empty(t, conn.take())
	assert.Equal(t, full+1, hm.fragTable.Len(), "the cookie gets it in past the full prefix")

	// The address with a cookie has a quota of its own, and once that is full nothing more is asked of it.
	for i := 1; i < fragTableConfig.MaxPerSource; i++ {
		fragID := uint32(7 + i)
		c := hm.cookies.make(fragKey{addr: via.UdpAddr, fragID: fragID}, time.Now())
		p, h := msg1Fragment(t, fragID, &c)
		hm.handleFragment(via, p, h)
	}
	assert.Equal(t, full+fragTableConfig.MaxPerSource, hm.fragTable.Len())
	c := hm.cookies.make(fragKey{addr: via.UdpAddr, fragID: 100}, time.Now())
	p, h = msg1Fragment(t, 100, &c)
	hm.handleFragment(via, p, h)
	assert.Equal(t, full+fragTableConfig.MaxPerSource, hm.fragTable.Len(), "a full address is turned away")
	assert.Empty(t, conn.take(), "without another cookie")
}

// never turns fragment support off: msg1 fragments and cookie replies are dropped unread, as a node without it would.
func TestNeverDropsFragments(t *testing.T) {
	hm, conn := newFragTestManager(t)
	via := ViaSender{UdpAddr: netip.MustParseAddrPort("192.0.2.1:4242")}
	hh := &HandshakeHostInfo{
		outbound: &outboundMessage{msg: make([]byte, header.Len+600)},
		machine:  testMachine(t, true),
		hostinfo: &HostInfo{localIndexId: 99},
	}
	hm.indexes[99] = hh

	hm.frag.Store(&fragmentConfig{mode: fragmentNever})
	p, h := msg1Fragment(t, 7, nil)
	hm.HandleIncoming(via, p, h)
	assert.Zero(t, hm.fragTable.Len())
	reply, rh := cookieReply(t, 99, 0xab)
	hm.HandleIncoming(via, reply, rh)
	assert.Nil(t, hh.outbound.sender)
	assert.Empty(t, conn.take())

	hm.frag.Store(&fragmentConfig{mode: fragmentAuto})
	hm.HandleIncoming(via, p, h)
	assert.Equal(t, 1, hm.fragTable.Len(), "auto reassembles")
}

// cookieReply builds a responder's cookie reply naming index.
func cookieReply(t *testing.T, index uint32, cookie byte) ([]byte, *header.H) {
	t.Helper()
	reply := make([]byte, header.Len, fragCookieReplyLen)
	header.Encode(reply, header.Version, header.Handshake, header.HandshakeIXPSK0Fragmented, index, fragCookieCounter)
	reply = append(reply, bytes16(cookie)...)
	var h header.H
	require.NoError(t, h.Parse(reply))
	return reply, &h
}

func TestHandleCookie(t *testing.T) {
	hm, conn := newFragTestManager(t)
	via := ViaSender{UdpAddr: netip.MustParseAddrPort("192.0.2.1:4242")}

	// A msg1 that was going as one packet switches to fragments, since only a fragment carries a cookie.
	stage0 := make([]byte, header.Len, header.Len+600)
	header.Encode(stage0, header.Version, header.Handshake, header.HandshakeIXPSK0, 0, 1)
	stage0 = append(stage0, make([]byte, 600)...)
	hh := &HandshakeHostInfo{
		outbound:    &outboundMessage{msg: stage0},
		machine:     testMachine(t, true),
		hostinfo:    &HostInfo{localIndexId: 99},
		lastRemotes: []netip.AddrPort{via.UdpAddr},
	}
	hm.indexes[99] = hh

	reply, h := cookieReply(t, 99, 0xab)
	hm.handleFragment(via, reply, h)
	require.NotNil(t, hh.outbound.sender)
	sent := conn.take()
	require.NotEmpty(t, sent, "an immediate resend")
	for _, p := range sent {
		var ph header.H
		require.NoError(t, ph.Parse(p))
		assert.Equal(t, header.HandshakeIXPSK0Fragmented, ph.Subtype)
		assert.Equal(t, uint64(1), ph.MessageCounter)
		fh, _, err := fragment.Parse(p[header.Len:])
		require.NoError(t, err)
		assert.True(t, fh.HasCookie())
		assert.Equal(t, fragment.Cookie(bytes16(0xab)), fh.Cookie)
		assert.Equal(t, uint32(99), fh.FragID, "named by the initiator's index, as the cookie is")
	}

	hm.handleFragment(via, reply, h)
	assert.Empty(t, conn.take(), "immediate resends are rate limited")

	t.Run("replies for other indexes are ignored", func(t *testing.T) {
		other, oh := cookieReply(t, 98, 0xab)
		hh.cookieResendAt = time.Time{}
		hm.handleFragment(via, other, oh)
		assert.Empty(t, conn.take())
	})

	t.Run("a reply of the wrong size is ignored", func(t *testing.T) {
		hh.cookieResendAt = time.Time{}
		hm.handleFragment(via, reply[:len(reply)-1], h)
		assert.Empty(t, conn.take())
	})

	t.Run("a reply from an address the attempt was not sent to only sets the cookie", func(t *testing.T) {
		// Anyone who knows the index can forge a reply, so its source may be a victim's address.
		elsewhere := ViaSender{UdpAddr: netip.MustParseAddrPort("198.51.100.7:4242")}
		forged, fh := cookieReply(t, 99, 0xcd)
		hh.cookieResendAt = time.Time{}
		hm.handleFragment(elsewhere, forged, fh)
		assert.Empty(t, conn.take(), "no resend to it")

		// The cookie still rides on the next attempt.
		now, later, err := hh.outbound.packets()
		require.NoError(t, err)
		fragH, _, err := fragment.Parse(append(now, later...)[0][header.Len:])
		require.NoError(t, err)
		assert.Equal(t, fragment.Cookie(bytes16(0xcd)), fragH.Cookie)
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
	pkt := header.Encode(make([]byte, header.Len, header.Len+len(msg)), header.Version, header.Handshake, header.HandshakeIXPSK0, 7, 2)
	s, err := fragment.NewSender(append(pkt, msg...), fragID)
	require.NoError(t, err)
	now, later, err := s.Attempt(fragment.DefaultRepair(s.Layout().K))
	require.NoError(t, err)
	return append(now, later...)
}

// feedMsg2 puts one packet through an attempt's slots.
func feedMsg2(t *testing.T, hh *HandshakeHostInfo, p []byte) (*fragment.Assembly, fragment.Header, bool) {
	t.Helper()
	fh, sym, err := fragment.Parse(p[header.Len:])
	require.NoError(t, err)
	a := hh.slotFor(fh)
	require.NotNil(t, a)
	ready, err := a.Add(fh, sym)
	require.NoError(t, err)
	return a, fh, ready
}

func slotsUsed(hh *HandshakeHostInfo) (n int, ids []uint32) {
	for _, s := range hh.fragSlots {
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

	hh := &HandshakeHostInfo{}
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
		hh := &HandshakeHostInfo{}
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
		hh := &HandshakeHostInfo{}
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

	t.Run("fragments for a handshake no longer pending take no slot", func(t *testing.T) {
		hm, _ := newFragTestManager(t)
		hh := &HandshakeHostInfo{hostinfo: &HostInfo{localIndexId: 42}}
		fh, sym, err := fragment.Parse(pktsB[0][header.Len:])
		require.NoError(t, err)
		hm.collectFragment(ViaSender{}, hh, &header.H{RemoteIndex: 42, MessageCounter: 2}, fh, sym)
		n, _ := slotsUsed(hh)
		assert.Zero(t, n)
	})
}

// A delayed repair is wanted while its hostinfo is pending under its index or, unless pendingOnly, is the tunnel under
// it, and never once the manager has stopped.
func TestRepairWanted(t *testing.T) {
	hm, _ := newFragTestManager(t)
	pend := func(hostinfo *HostInfo) {
		hm.Lock()
		hm.indexes[hostinfo.localIndexId] = &HandshakeHostInfo{hostinfo: hostinfo, machine: testMachine(t, true)}
		hm.Unlock()
	}
	establish := func(hostinfo *HostInfo) {
		hm.mainHostMap.Lock()
		hm.mainHostMap.Indexes[hostinfo.localIndexId] = hostinfo
		hm.mainHostMap.Unlock()
	}

	pending, completed, tunnel, gone := &HostInfo{localIndexId: 1}, &HostInfo{localIndexId: 2}, &HostInfo{localIndexId: 3}, &HostInfo{localIndexId: 4}
	pend(pending)
	establish(completed)
	establish(tunnel)

	for _, tc := range []struct {
		name  string
		owner repairOwner
		want  bool
	}{
		{"pending attempt", repairOwner{hostinfo: pending, pendingOnly: true}, true},
		{"completed attempt, moved to the main hostmap", repairOwner{hostinfo: completed, pendingOnly: true}, false},
		{"deleted attempt", repairOwner{hostinfo: gone, pendingOnly: true}, false},
		{"pending responder", repairOwner{hostinfo: pending}, true},
		{"responder's tunnel", repairOwner{hostinfo: tunnel}, true},
		{"closed tunnel", repairOwner{hostinfo: gone}, false},
		{"no hostinfo", repairOwner{}, true},
	} {
		assert.Equal(t, tc.want, hm.repairWanted(tc.owner), tc.name)
	}

	hm.stopped.Store(true)
	assert.False(t, hm.repairWanted(repairOwner{hostinfo: tunnel}), "nothing once the manager stops")
}

// A responder's msg2 repair lasts as long as its tunnel when msg2 ends the handshake, and only until msg3 completes it
// when the responder waits for msg3: msg3 proves msg2 arrived.
func TestResponseRepairOwner(t *testing.T) {
	hm, _ := newFragTestManager(t)

	ix := &HostInfo{localIndexId: 1, ConnectionState: &ConnectionState{}}
	hm.mainHostMap.Lock()
	hm.mainHostMap.Indexes[ix.localIndexId] = ix
	hm.mainHostMap.Unlock()
	assert.True(t, hm.repairWanted(responseRepairOwner(ix)), "IX responder, tunnel up")

	waiting := &HostInfo{localIndexId: 2}
	owner := responseRepairOwner(waiting)
	hm.Lock()
	hm.indexes[waiting.localIndexId] = &HandshakeHostInfo{hostinfo: waiting, machine: testMachine(t, false)}
	hm.Unlock()
	assert.True(t, hm.repairWanted(owner), "responder waiting for msg3")

	// msg3 completes it: the responder leaves the indexes and its tunnel goes live.
	hm.Lock()
	delete(hm.indexes, waiting.localIndexId)
	hm.Unlock()
	waiting.ConnectionState = &ConnectionState{}
	hm.mainHostMap.Lock()
	hm.mainHostMap.Indexes[waiting.localIndexId] = waiting
	hm.mainHostMap.Unlock()
	assert.False(t, hm.repairWanted(owner), "msg3 arrived, so msg2 did")
}

// Repair fragments go out after the repair delay, and are counted when sent; a repair whose owner ended before the
// delay is neither sent nor counted.
func TestSendFragmentedDelayedRepair(t *testing.T) {
	hm, conn := newFragTestManager(t)
	hm.frag.Store(&fragmentConfig{repairDelay: 5 * time.Millisecond})
	hm.messageMetrics = newMessageMetrics()
	counter := metrics.GetOrRegisterCounter("messages.tx.handshake_ixpsk0_fragmented", nil)
	pkt := header.Encode(make([]byte, header.Len), header.Version, header.Handshake, header.HandshakeIXPSK0Fragmented, 0, 1)
	now, later := [][]byte{pkt}, [][]byte{pkt, pkt}
	send := func(p []byte) error { return conn.WriteTo(p, netip.AddrPort{}) }

	tunnel := &HostInfo{localIndexId: 7}
	hm.mainHostMap.Lock()
	hm.mainHostMap.Indexes[7] = tunnel
	hm.mainHostMap.Unlock()

	before := counter.Count()
	require.NoError(t, hm.sendFragmented(now, later, send, repairOwner{hostinfo: tunnel}))
	var sent int
	require.Eventually(t, func() bool {
		sent += len(conn.take())
		return sent == 3
	}, time.Second, time.Millisecond, "the data fragment and, after the delay, the repair go out")
	assert.Equal(t, int64(3), counter.Count()-before, "all three are counted")

	// Owned by nothing current, the repair is dropped when due.
	before = counter.Count()
	require.NoError(t, hm.sendFragmented(now, later, send, repairOwner{hostinfo: &HostInfo{localIndexId: 8}}))
	assert.Len(t, conn.take(), 1)
	time.Sleep(20 * time.Millisecond)
	assert.Empty(t, conn.take(), "the repair is dropped")
	assert.Equal(t, int64(1), counter.Count()-before, "and not counted")
}

// A message that can not go out at all, here one answering a relayed message with no relay to send through, does not
// become the outbound message: the handshake is abandoned by its caller instead of retrying what can never arrive.
func TestSetOutboundUnsendable(t *testing.T) {
	hm, conn := newFragTestManager(t)
	msg1 := &outboundMessage{msg: make([]byte, header.Len+100)}
	hh := &HandshakeHostInfo{outbound: msg1, counter: 4, hostinfo: &HostInfo{localIndexId: 42}}

	msg3 := make([]byte, header.Len, header.Len+100)
	header.Encode(msg3, header.Version, header.Handshake, header.HandshakeIXHybrid, 7, 3)
	msg3 = append(msg3, make([]byte, 100)...)

	require.Error(t, hm.setOutbound(hh, msg3, ViaSender{IsRelayed: true}, true))
	assert.Same(t, msg1, hh.outbound)
	assert.False(t, msg1.replaced.Load())
	assert.Equal(t, int64(4), hh.counter)
	assert.Empty(t, conn.take())

	// By a path that exists it takes msg1's place, as fragments since it answers fragments, and the retries start over.
	via := ViaSender{UdpAddr: netip.MustParseAddrPort("192.0.2.1:4242")}
	require.NoError(t, hm.setOutbound(hh, msg3, via, true))
	require.NotSame(t, msg1, hh.outbound)
	assert.True(t, msg1.replaced.Load(), "a delayed repair of msg1 is no longer wanted")
	assert.False(t, hm.repairWanted(repairOwner{hostinfo: hh.hostinfo, pendingOnly: true, message: msg1}))
	assert.NotNil(t, hh.outbound.sender)
	assert.Equal(t, int64(1), hh.counter)
	assert.Nil(t, hh.firstMessage(), "it is bound to the path msg2 came by")

	hm.sendOutbound(hh)
	sent := conn.take()
	require.NotEmpty(t, sent)
	for _, p := range sent {
		var h header.H
		require.NoError(t, h.Parse(p))
		assert.Equal(t, header.HandshakeIXHybridFragmented, h.Subtype)
	}
}

// A relay coming up sends the pending handshake through it at once, the attempt's packets as they are, rather than
// leaving it to the next retry.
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

	stage0 := make([]byte, header.Len, header.Len+600)
	header.Encode(stage0, header.Version, header.Handshake, header.HandshakeIXPSK0, 0, 1)
	stage0 = append(stage0, make([]byte, 600)...)
	hh := &HandshakeHostInfo{hostinfo: &HostInfo{vpnAddrs: []netip.Addr{target}, localIndexId: 99}}
	hm.vpnIps[target] = hh

	// Pending, but its msg1 is not built yet.
	hm.relayEstablished(target, relay, send)
	assert.Empty(t, sent)

	hh.outbound = &outboundMessage{msg: stage0}
	hm.relayEstablished(target, relay, send)
	require.Len(t, sent, 1)
	assert.Equal(t, stage0, sent[0])

	// As fragments, when msg1 travels so.
	sent = nil
	require.NoError(t, hh.outbound.useFragments(99))
	hm.relayEstablished(target, relay, send)
	require.NotEmpty(t, sent)
	for _, p := range sent {
		var h header.H
		require.NoError(t, h.Parse(p))
		assert.Equal(t, header.HandshakeIXPSK0Fragmented, h.Subtype)
	}

	// A later message is bound to the path the peer answered by, and a new relay is not that path.
	sent = nil
	hh.outbound.sendOnReturnPath = send
	hm.relayEstablished(target, relay, send)
	assert.Empty(t, sent)
}

// Coalesced repair sends deliver later packets to every target and count each target in message metrics,
// whether delayed or sent immediately, and drop everything if the handshake completes or the manager stops.
func TestFragmentScheduleRepairCoalesced(t *testing.T) {
	pkt := header.Encode(make([]byte, header.Len), header.Version, header.Handshake, header.HandshakeIXPSK0Fragmented, 0, 1)
	later := [][]byte{pkt, pkt}
	counter := metrics.GetOrRegisterCounter("messages.tx.handshake_ixpsk0_fragmented", nil)

	newTarget := func() (func([]byte) error, func() int) {
		var mu sync.Mutex
		var n int
		return func([]byte) error {
				mu.Lock()
				n++
				mu.Unlock()
				return nil
			}, func() int {
				mu.Lock()
				defer mu.Unlock()
				return n
			}
	}

	t.Run("delayed repair reaches all targets and counts each", func(t *testing.T) {
		hm, _ := newFragTestManager(t)
		hm.frag.Store(&fragmentConfig{repairDelay: 5 * time.Millisecond})
		hm.messageMetrics = newMessageMetrics()

		pending := &HostInfo{localIndexId: 11}
		hm.Lock()
		hm.indexes[11] = &HandshakeHostInfo{hostinfo: pending}
		hm.Unlock()

		s1, n1 := newTarget()
		s2, n2 := newTarget()
		s3, n3 := newTarget()

		before := counter.Count()
		hm.scheduleRepair(later, repairOwner{hostinfo: pending, pendingOnly: true}, s1, s2, s3)
		require.Eventually(t, func() bool {
			return n1() == 2 && n2() == 2 && n3() == 2
		}, time.Second, time.Millisecond)
		assert.Equal(t, int64(6), counter.Count()-before)
	})

	t.Run("non-positive delay sends immediately to all targets", func(t *testing.T) {
		hm, _ := newFragTestManager(t)
		hm.frag.Store(&fragmentConfig{repairDelay: 0})
		hm.messageMetrics = newMessageMetrics()

		s1, n1 := newTarget()
		s2, n2 := newTarget()

		before := counter.Count()
		hm.scheduleRepair(later, repairOwner{hostinfo: &HostInfo{localIndexId: 12}, pendingOnly: true}, s1, s2)
		assert.Equal(t, 2, n1())
		assert.Equal(t, 2, n2())
		assert.Equal(t, int64(4), counter.Count()-before)
	})

	t.Run("suppressed when handshake completes before repair delay", func(t *testing.T) {
		hm, _ := newFragTestManager(t)
		hm.frag.Store(&fragmentConfig{repairDelay: 15 * time.Millisecond})
		hm.messageMetrics = newMessageMetrics()

		hi := &HostInfo{localIndexId: 13}
		hm.Lock()
		hm.indexes[13] = &HandshakeHostInfo{hostinfo: hi}
		hm.Unlock()

		s1, n1 := newTarget()
		s2, n2 := newTarget()

		before := counter.Count()
		hm.scheduleRepair(later, repairOwner{hostinfo: hi, pendingOnly: true}, s1, s2)

		// Move hostinfo from pending to the main hostmap to simulate handshake completion.
		hm.Lock()
		delete(hm.indexes, 13)
		hm.Unlock()
		hm.mainHostMap.Lock()
		hm.mainHostMap.Indexes[13] = hi
		hm.mainHostMap.Unlock()

		time.Sleep(35 * time.Millisecond)
		assert.Zero(t, n1())
		assert.Zero(t, n2())
		assert.Equal(t, int64(0), counter.Count()-before)
	})

	t.Run("suppressed when manager stops before repair delay", func(t *testing.T) {
		hm, _ := newFragTestManager(t)
		hm.frag.Store(&fragmentConfig{repairDelay: 15 * time.Millisecond})
		hm.messageMetrics = newMessageMetrics()

		hi := &HostInfo{localIndexId: 14}
		hm.Lock()
		hm.indexes[14] = &HandshakeHostInfo{hostinfo: hi}
		hm.Unlock()

		s1, n1 := newTarget()
		s2, n2 := newTarget()

		before := counter.Count()
		hm.scheduleRepair(later, repairOwner{hostinfo: hi, pendingOnly: true}, s1, s2)
		hm.stopped.Store(true)

		time.Sleep(35 * time.Millisecond)
		assert.Zero(t, n1())
		assert.Zero(t, n2())
		assert.Equal(t, int64(0), counter.Count()-before)
	})
}

// handleOutbound coalesces delayed repair fragments for all direct remotes and established relays onto one timer,
// and suppresses them if the handshake completes before the delay fires.
func TestHandshakeOutboundCoalescedRepair(t *testing.T) {
	setup := func(t *testing.T, delay time.Duration) (
		*HandshakeManager, *fragRecordingConn, *HandshakeHostInfo,
		netip.Addr, netip.AddrPort, netip.AddrPort, netip.AddrPort,
	) {
		t.Helper()
		hm, conn := newFragTestManager(t)
		hm.frag.Store(&fragmentConfig{mode: fragmentAlways, repairDelay: delay})
		hm.messageMetrics = newMessageMetrics()

		cfg := config.NewC(hm.l)
		cm, err := newConnectionManagerFromConfig(hm.l, cfg, hm.mainHostMap, NewPunchyFromConfig(hm.l, cfg, nil))
		require.NoError(t, err)
		rm := &relayManager{l: hm.l, hostmap: hm.mainHostMap}
		rm.useRelays.Store(true)
		hm.f.relayManager = rm
		hm.f.connectionManager = cm
		hm.f.writers = []udp.Conn{conn}
		hm.f.myVpnAddrsTable = new(bart.Lite)

		targetVpn := netip.MustParseAddr("10.0.0.2")
		relayVpn := netip.MustParseAddr("10.0.0.3")
		remote1 := netip.MustParseAddrPort("192.0.2.1:4242")
		remote2 := netip.MustParseAddrPort("192.0.2.2:4242")
		relayRemote := netip.MustParseAddrPort("198.51.100.3:4242")

		// Install an established relay tunnel to targetVpn via relayVpn.
		relayHI := &HostInfo{
			vpnAddrs:     []netip.Addr{relayVpn},
			localIndexId: 50,
			remotes:      NewRemoteList([]netip.Addr{relayVpn}, nil),
			ConnectionState: &ConnectionState{
				eKey: relayBatchKey(noise.CipherAESGCM, 1),
			},
			relayState: RelayState{
				relayForByAddr: map[netip.Addr]*Relay{},
				relayForByIdx:  map[uint32]*Relay{},
			},
		}
		relayHI.SetRemote(relayRemote)
		hm.mainHostMap.unlockedAddHostInfo(relayHI, hm.f)
		remoteIdx := uint32(77)
		_, err = AddRelay(hm.l, relayHI, hm.mainHostMap, targetVpn, &remoteIdx, TerminalType, Established)
		require.NoError(t, err)

		// Install a pending outbound handshake to targetVpn with two direct remotes and one relay.
		rl := NewRemoteList([]netip.Addr{targetVpn}, nil)
		rl.unlockedSetV4(targetVpn, targetVpn, []*V4AddrPort{
			{Addr: 0xc0000201, Port: 4242},
			{Addr: 0xc0000202, Port: 4242},
		}, func(netip.Addr, *V4AddrPort) bool { return true })
		rl.unlockedSetRelay(targetVpn, []netip.Addr{relayVpn})

		hi := &HostInfo{
			vpnAddrs:        []netip.Addr{targetVpn},
			HandshakePacket: map[uint8][]byte{},
			remotes:         rl,
			relayState: RelayState{
				relayForByAddr: map[netip.Addr]*Relay{},
				relayForByIdx:  map[uint32]*Relay{},
			},
		}
		hh := &HandshakeHostInfo{
			hostinfo:  hi,
			startTime: time.Now(),
			attempt:   1,
		}
		hm.Lock()
		hm.vpnIps[targetVpn] = hh
		hm.Unlock()

		return hm, conn, hh, targetVpn, remote1, remote2, relayRemote
	}

	counter := metrics.GetOrRegisterCounter("messages.tx.handshake_ixpsk0_fragmented", nil)

	t.Run("reaches all direct remotes and established relays", func(t *testing.T) {
		hm, conn, hh, targetVpn, remote1, remote2, relayRemote := setup(t, 5*time.Millisecond)
		before := counter.Count()

		hm.handleOutbound(outboundRetry{vpnAddr: targetVpn, attempt: 1}, false)
		require.NotNil(t, hh.outbound)
		require.NotNil(t, hh.outbound.sender)
		k := hh.outbound.sender.Layout().K
		repair := fragment.DefaultRepair(k)
		require.Positive(t, repair)

		totals := map[netip.AddrPort]int{}
		require.Eventually(t, func() bool {
			for addr, pkts := range conn.takeByAddr() {
				totals[addr] += len(pkts)
			}
			return totals[remote1] == k+repair && totals[remote2] == k+repair && totals[relayRemote] == k+repair
		}, time.Second, time.Millisecond)
		assert.Equal(t, int64(3*(k+repair)), counter.Count()-before)
	})

	t.Run("suppressed when handshake completes before repair fires", func(t *testing.T) {
		hm, conn, hh, targetVpn, remote1, remote2, relayRemote := setup(t, 20*time.Millisecond)
		before := counter.Count()

		hm.handleOutbound(outboundRetry{vpnAddr: targetVpn, attempt: 1}, false)
		require.NotNil(t, hh.outbound)
		require.NotNil(t, hh.outbound.sender)
		k := hh.outbound.sender.Layout().K

		// Complete the handshake before the repair delay elapses.
		hm.Lock()
		delete(hm.indexes, hh.hostinfo.localIndexId)
		delete(hm.vpnIps, targetVpn)
		hm.Unlock()
		hm.mainHostMap.Lock()
		hm.mainHostMap.Indexes[hh.hostinfo.localIndexId] = hh.hostinfo
		hm.mainHostMap.Unlock()

		time.Sleep(45 * time.Millisecond)
		got := conn.takeByAddr()
		assert.Len(t, got[remote1], k)
		assert.Len(t, got[remote2], k)
		assert.Len(t, got[relayRemote], k)
		assert.Equal(t, int64(3*k), counter.Count()-before)
	})
}
