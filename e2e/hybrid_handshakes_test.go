//go:build e2e_testing && !fips140v1.0

package e2e

import (
	"fmt"
	"net/netip"
	"sync"
	"testing"
	"time"

	"github.com/slackhq/nebula"
	"github.com/slackhq/nebula/cert"
	"github.com/slackhq/nebula/cert_test"
	"github.com/slackhq/nebula/e2e/router"
	"github.com/slackhq/nebula/handshake/fragment"
	"github.com/slackhq/nebula/header"
	"github.com/slackhq/nebula/udp"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

const hybridCurve = cert.Curve_Ed25519_MLKEM768_MLDSA65

// hybridConfig is the config every hybrid node in these tests starts from: repair fragments go right behind the data,
// which keeps the router's packet order deterministic.
func hybridConfig() m {
	return m{"handshakes": m{"repair_delay": "0s"}}
}

// isHybrid reports whether h is a hybrid handshake packet, a fragment or a cookie reply.
func isHybrid(h *header.H) bool {
	return h != nil && (h.Subtype == header.HandshakeIXHybrid || h.Subtype == header.HandshakeIXHybridFragmented)
}

// hybridTally counts handshake packets by pattern and message.
type hybridTally struct {
	sync.Mutex
	hybrid, classical int
	msg3              int
	maxLen            int
}

func (ht *hybridTally) observe(p *udp.Packet) {
	h, _ := handshakeOf(p)
	if h == nil {
		return
	}
	ht.Lock()
	defer ht.Unlock()
	if isHybrid(h) {
		ht.hybrid++
		ht.maxLen = max(ht.maxLen, len(p.Data))
		if h.MessageCounter == 3 {
			ht.msg3++
		}
	} else {
		ht.classical++
	}
}

func isType(p *udp.Packet, t header.MessageType) bool {
	h := &header.H{}
	return h.Parse(p.Data) == nil && h.Type == t
}

func isRelayed(p *udp.Packet) bool {
	outer := &header.H{}
	return outer.Parse(p.Data) == nil && outer.Type == header.Message && outer.Subtype == header.MessageRelay
}

// hybridCA signs the certificates of hybrid nodes.
type hybridCA struct {
	ca  cert.Certificate
	key []byte
}

func newHybridCA(t *testing.T) hybridCA {
	t.Helper()
	now := time.Now()
	c, _, key, _ := cert_test.NewTestCaCert(cert.Version2, hybridCurve, now, now.Add(10*time.Minute), nil, nil, []string{})
	return hybridCA{ca: c, key: key}
}

// server starts a node on the hybrid curve, with a v2 hybrid certificate signed by the CA, which it trusts.
func (ca hybridCA) server(name, network string, overrides m) (*nebula.Control, []netip.Prefix, netip.AddrPort) {
	nets := []netip.Prefix{netip.MustParsePrefix(network)}
	c, _, keyPEM, _ := cert_test.NewTestCert(cert.Version2, hybridCurve, ca.ca, ca.key, name, ca.ca.NotBefore(), ca.ca.NotAfter(), nets, nil, []string{})
	control, vpn, udpAddr, _ := newServer([]cert.Certificate{ca.ca}, []cert.Certificate{c}, keyPEM, overrides)
	return control, vpn, udpAddr
}

// newHybridPair builds two hybrid nodes, me initiating to them.
func newHybridPair(t *testing.T, mine, theirs m) (myControl, theirControl *nebula.Control, myVpn, theirVpn []netip.Prefix, myUdp, theirUdp netip.AddrPort, r *router.R) {
	t.Helper()
	ca := newHybridCA(t)
	myControl, myVpn, myUdp = ca.server("me", "10.128.0.1/24", mine)
	theirControl, theirVpn, theirUdp = ca.server("them", "10.128.0.2/24", theirs)
	myControl.InjectLightHouseAddr(theirVpn[0].Addr(), theirUdp)
	r = router.NewR(t, myControl, theirControl)
	myControl.Start()
	theirControl.Start()
	return
}

// routeUntilTunnelData routes until tunnel data reaches to. fn sees every packet first, and anything but KeepRouting
// from it is what happens to the packet.
func routeUntilTunnelData(t *testing.T, r *router.R, to *nebula.Control, timeout time.Duration, fn func(p *udp.Packet, receiver *nebula.Control) router.ExitType) bool {
	t.Helper()
	return r.RouteForAllExitFuncOrTimeout(timeout, func(p *udp.Packet, receiver *nebula.Control) router.ExitType {
		if fn != nil {
			if e := fn(p, receiver); e != router.KeepRouting {
				return e
			}
		}
		if isTunnelData(p, receiver, to) {
			return router.RouteAndExit
		}
		return router.KeepRouting
	})
}

// peerCurve is the curve of the certificate c's tunnel to vpnAddr was made with.
func peerCurve(t *testing.T, c *nebula.Control, vpnAddr netip.Addr) cert.Curve {
	t.Helper()
	hi := c.GetHostInfoByVpnAddr(vpnAddr, false)
	require.NotNil(t, hi)
	return hi.Cert.Curve()
}

func TestHybridHandshake(t *testing.T) {
	t.Parallel()
	myControl, theirControl, myVpn, theirVpn, myUdp, theirUdp, r := newHybridPair(t, hybridConfig(), hybridConfig())
	defer r.RenderFlow()

	var tally hybridTally
	var recvErrors int
	myControl.InjectTunPacket(BuildTunUDPPacket(theirVpn[0].Addr(), 80, myVpn[0].Addr(), 80, []byte("Hi from me")))
	require.True(t, routeUntilTunnelData(t, r, theirControl, 5*time.Second, func(p *udp.Packet, _ *nebula.Control) router.ExitType {
		tally.observe(p)
		if isType(p, header.RecvError) {
			recvErrors++
		}
		return router.KeepRouting
	}), "tunnel never came up")

	assertUdpPacket(t, []byte("Hi from me"), theirControl.GetFromTun(true), myVpn[0].Addr(), theirVpn[0].Addr(), 80, 80)
	assert.Zero(t, tally.classical, "a hybrid node makes hybrid handshakes only")
	assert.GreaterOrEqual(t, tally.hybrid, 6+7+1, "all three messages travel as several fragments")
	assert.Positive(t, tally.msg3)
	assert.LessOrEqual(t, tally.maxLen, fragment.MaxPacketLen)
	assert.Zero(t, recvErrors)

	assertHostInfoPair(t, myUdp, theirUdp, myVpn, theirVpn, myControl, theirControl)
	assertTunnel(t, myVpn[0].Addr(), theirVpn[0].Addr(), myControl, theirControl, r)
	for _, c := range []*nebula.Control{myControl, theirControl} {
		assert.Empty(t, c.ListHostmapIndexes(true), "no pending index may outlive the handshake")
	}
	assert.Equal(t, hybridCurve, peerCurve(t, myControl, theirVpn[0].Addr()))
	assert.Equal(t, hybridCurve, peerCurve(t, theirControl, myVpn[0].Addr()))

	myControl.Stop()
	theirControl.Stop()
}

// TestHybridFragmentNever checks a hybrid handshake does not need fragments: with handshakes.fragment: never each of
// its three messages travels as one packet, as big as it is, as a classical one does.
func TestHybridFragmentNever(t *testing.T) {
	t.Parallel()
	never := func() m { return m{"handshakes": m{"repair_delay": "0s", "fragment": "never"}} }
	myControl, theirControl, myVpn, theirVpn, _, _, r := newHybridPair(t, never(), never())
	defer r.RenderFlow()

	myControl.InjectTunPacket(BuildTunUDPPacket(theirVpn[0].Addr(), 80, myVpn[0].Addr(), 80, []byte("Hi from me")))
	seen := map[uint64]int{}
	require.True(t, routeUntilTunnelData(t, r, theirControl, 5*time.Second, func(p *udp.Packet, _ *nebula.Control) router.ExitType {
		var h header.H
		if h.Parse(p.Data) == nil && h.Type == header.Handshake {
			assert.Equal(t, header.HandshakeIXHybrid, h.Subtype, "a handshake message travelled as fragments")
			seen[h.MessageCounter]++
		}
		return router.KeepRouting
	}), "tunnel never came up")
	assertUdpPacket(t, []byte("Hi from me"), theirControl.GetFromTun(true), myVpn[0].Addr(), theirVpn[0].Addr(), 80, 80)
	assert.Equal(t, hybridCurve, peerCurve(t, myControl, theirVpn[0].Addr()))
	assert.Equal(t, map[uint64]int{1: 1, 2: 1, 3: 1}, seen, "one packet per message")

	myControl.Stop()
	theirControl.Stop()
}

// TestHybridAndClassicalNeverMeet has a classical node and a hybrid node try to reach each other, each way. Curves
// never mix in a handshake, so each side's msg1 goes unanswered and neither ends up with a tunnel.
func TestHybridAndClassicalNeverMeet(t *testing.T) {
	t.Parallel()
	hca := newHybridCA(t)
	now := time.Now()
	cca, _, ccaKey, _ := cert_test.NewTestCaCert(cert.Version2, cert.Curve_CURVE25519, now, now.Add(10*time.Minute), nil, nil, []string{})
	// Each trusts both CAs, so only the curves keep them apart.
	trustBoth := func() m {
		cfg := hybridConfig()
		b1, _ := hca.ca.MarshalPEM()
		b2, _ := cca.MarshalPEM()
		cfg["pki"] = m{"ca": string(b1) + string(b2)}
		return cfg
	}
	hybridControl, hybridVpn, hybridUdp := hca.server("hybrid", "10.128.0.1/24", trustBoth())
	classicalCert, _, classicalKey, _ := cert_test.NewTestCert(cert.Version2, cert.Curve_CURVE25519, cca, ccaKey, "classical", cca.NotBefore(), cca.NotAfter(), []netip.Prefix{netip.MustParsePrefix("10.128.0.2/24")}, nil, []string{})
	classicalControl, classicalVpn, classicalUdp, _ := newServer([]cert.Certificate{cca, hca.ca}, []cert.Certificate{classicalCert}, classicalKey, trustBoth())
	hybridControl.InjectLightHouseAddr(classicalVpn[0].Addr(), classicalUdp)
	classicalControl.InjectLightHouseAddr(hybridVpn[0].Addr(), hybridUdp)
	r := router.NewR(t, hybridControl, classicalControl)
	defer r.RenderFlow()
	hybridControl.Start()
	classicalControl.Start()

	var tally hybridTally
	var msg2 int
	route := func(to *nebula.Control) bool {
		return routeUntilTunnelData(t, r, to, time.Second, func(p *udp.Packet, _ *nebula.Control) router.ExitType {
			tally.observe(p)
			if h, _ := handshakeOf(p); h != nil && h.MessageCounter >= 2 {
				msg2++
			}
			return router.KeepRouting
		})
	}

	hybridControl.InjectTunPacket(BuildTunUDPPacket(classicalVpn[0].Addr(), 80, hybridVpn[0].Addr(), 80, []byte("Hi from hybrid")))
	assert.False(t, route(classicalControl), "a hybrid node can not reach a classical one")
	classicalControl.InjectTunPacket(BuildTunUDPPacket(hybridVpn[0].Addr(), 80, classicalVpn[0].Addr(), 80, []byte("Hi from classical")))
	assert.False(t, route(hybridControl), "nor the other way around")

	assert.Positive(t, tally.hybrid, "the hybrid node tried")
	assert.Positive(t, tally.classical, "the classical node tried")
	assert.Zero(t, msg2, "neither msg1 was answered")
	assert.Nil(t, hybridControl.GetHostInfoByVpnAddr(classicalVpn[0].Addr(), false))
	assert.Nil(t, classicalControl.GetHostInfoByVpnAddr(hybridVpn[0].Addr(), false))

	hybridControl.Stop()
	classicalControl.Stop()
}

// TestHybridConfirmationLost loses all three of the responder's initial confirmation copies.
// The initiator holds its queued data, keeps resending msg3 and TestRequest,
// and only promotes the tunnel and flushes its queued data after the responder confirms again.
func TestHybridConfirmationLost(t *testing.T) {
	t.Parallel()
	// Three retries make the handshake timeout 400ms, so the wait below outlasts it.
	mine := hybridConfig()
	mine["handshakes"].(m)["retries"] = 3
	myControl, theirControl, myVpn, theirVpn, _, _, r := newHybridPair(t, mine, hybridConfig())
	defer r.RenderFlow()

	var tally hybridTally
	var droppedConfirms, confirms, dataBeforeConfirm int
	myControl.InjectTunPacket(BuildTunUDPPacket(theirVpn[0].Addr(), 80, myVpn[0].Addr(), 80, []byte("Hi from me")))
	r.RouteForAllExitFuncOrTimeout(2*time.Second, func(p *udp.Packet, receiver *nebula.Control) router.ExitType {
		tally.observe(p)
		if isTunnelData(p, receiver, theirControl) && confirms == 0 {
			dataBeforeConfirm++
		}
		if receiver == myControl && isType(p, header.Test) {
			if droppedConfirms < 3 {
				droppedConfirms++
				return router.Drop
			}
			confirms++
			return router.RouteAndExit
		}
		return router.KeepRouting
	})

	assert.Equal(t, 3, droppedConfirms)
	assert.Positive(t, confirms, "the responder confirms again")
	assert.Zero(t, dataBeforeConfirm, "no queued application data may be flushed before confirmation decrypts")
	assert.Greater(t, tally.msg3, 4, "msg3 was resent with fresh symbols")

	// Now that confirmation reached myControl, the queued application packet flushes to theirControl.
	require.True(t, routeUntilTunnelData(t, r, theirControl, 2*time.Second, nil), "queued packet never flushed after confirmation")
	assertUdpPacket(t, []byte("Hi from me"), theirControl.GetFromTun(true), myVpn[0].Addr(), theirVpn[0].Addr(), 80, 80)

	// Long past the handshake timeout, the tunnel must still be there.
	time.Sleep(700 * time.Millisecond)
	r.FlushAll()
	assertTunnel(t, myVpn[0].Addr(), theirVpn[0].Addr(), myControl, theirControl, r)

	myControl.Stop()
	theirControl.Stop()
}

// TestHybridConfirmationSurvivesLoss drops the responder's first (and, in a second subtest,
// first two) TestReply confirmation copies with the default repair_delay and verifies that
// the initiator confirms from a later spaced copy without waiting for its own retry.
func TestHybridConfirmationSurvivesLoss(t *testing.T) {
	t.Parallel()
	for _, dropCount := range []int{1, 2} {
		t.Run(fmt.Sprintf("drop_%d", dropCount), func(t *testing.T) {
			t.Parallel()
			// Give the initiator a long retry interval so its own retry cannot mask a missing
			// responder follow-up; leave the responder on the default repair_delay (10ms).
			mine := m{"handshakes": m{"try_interval": "500ms", "repair_delay": "0s"}}
			theirs := m{}
			myControl, theirControl, myVpn, theirVpn, _, _, r := newHybridPair(t, mine, theirs)
			defer r.RenderFlow()

			var tally hybridTally
			var droppedConfirms, confirms, testRequests, dataBeforeConfirm int
			myControl.InjectTunPacket(BuildTunUDPPacket(theirVpn[0].Addr(), 80, myVpn[0].Addr(), 80, []byte("Hi from me")))
			require.True(t, routeUntilTunnelData(t, r, theirControl, 3*time.Second, func(p *udp.Packet, receiver *nebula.Control) router.ExitType {
				tally.observe(p)
				if isTunnelData(p, receiver, theirControl) && confirms == 0 {
					dataBeforeConfirm++
				}
				if receiver == theirControl && isType(p, header.Test) {
					testRequests++
				}
				if receiver == myControl && isType(p, header.Test) {
					if droppedConfirms < dropCount {
						droppedConfirms++
						return router.Drop
					}
					confirms++
				}
				return router.KeepRouting
			}), "tunnel never confirmed from a later TestReply copy")

			assert.Equal(t, dropCount, droppedConfirms)
			assert.Positive(t, confirms, "initiator confirmed from a later TestReply copy")
			assert.Zero(t, dataBeforeConfirm, "no queued data flushed before confirmation")
			assert.Zero(t, testRequests, "initiator confirmed without sending a retry TestRequest")
			assert.LessOrEqual(t, tally.msg3, 4, "initiator did not resend msg3")
			assertUdpPacket(t, []byte("Hi from me"), theirControl.GetFromTun(true), myVpn[0].Addr(), theirVpn[0].Addr(), 80, 80)

			assertTunnel(t, myVpn[0].Addr(), theirVpn[0].Addr(), myControl, theirControl, r)
			for _, c := range []*nebula.Control{myControl, theirControl} {
				assert.Empty(t, c.ListHostmapIndexes(true), "no pending index may outlive the handshake")
			}

			myControl.Stop()
			theirControl.Stop()
		})
	}
}

// TestHybridNeverConfirmed loses every msg3.
// The responder never completes and must not answer the initiator's confirming probes with RecvErrors while pending;
// the initiator never flushes queued application traffic and abandons the unconfirmed handshake cleanly
// at timeout (or on RecvError after the responder expires).
func TestHybridNeverConfirmed(t *testing.T) {
	t.Parallel()
	mine := hybridConfig()
	mine["handshakes"].(m)["retries"] = 3
	theirs := hybridConfig()
	theirs["handshakes"].(m)["retries"] = 3
	myControl, theirControl, myVpn, theirVpn, _, _, r := newHybridPair(t, mine, theirs)
	defer r.RenderFlow()

	var recvErrors, dropped, dataSent int
	myControl.InjectTunPacket(BuildTunUDPPacket(theirVpn[0].Addr(), 80, myVpn[0].Addr(), 80, []byte("Hi from me")))
	r.RouteForAllExitFuncOrTimeout(2500*time.Millisecond, func(p *udp.Packet, receiver *nebula.Control) router.ExitType {
		if isTunnelData(p, receiver, theirControl) {
			dataSent++
		}
		if h, fh := handshakeOf(p); fh != nil && h.MessageCounter == 3 {
			dropped++
			return router.Drop
		}
		// The initiator keeps confirming past the responder's expiry, see TestHybridResponderExpiresWhileConfirming.
		if isType(p, header.RecvError) && len(theirControl.ListHostmapIndexes(true)) > 0 {
			recvErrors++
		}
		return router.KeepRouting
	})

	assert.Greater(t, dropped, 4, "msg3 is resent")
	assert.Zero(t, dataSent, "no queued application traffic may be sent while unconfirmed")
	assert.Zero(t, recvErrors, "probes for a pending responder are dropped quietly")
	assert.Nil(t, theirControl.GetHostInfoByVpnAddr(myVpn[0].Addr(), false), "the responder never completes")
	assert.Nil(t, myControl.GetHostInfoByVpnAddr(theirVpn[0].Addr(), false), "the initiator never promoted the tunnel")
	assert.Empty(t, theirControl.ListHostmapIndexes(true), "the pending responder expired")

	myControl.Stop()
	theirControl.Stop()
}

// TestHybridHoldsTrafficUntilConfirmed verifies that after sending msg3,
// the initiator keeps the tunnel out of mainHostMap and holds both initially queued
// and subsequently arriving application packets until the responder's confirmation packet decrypts.
func TestHybridHoldsTrafficUntilConfirmed(t *testing.T) {
	t.Parallel()
	myControl, theirControl, myVpn, theirVpn, _, _, r := newHybridPair(t, hybridConfig(), hybridConfig())
	defer r.RenderFlow()

	var heldConfirm *udp.Packet
	var dataBeforeConfirm int
	myControl.InjectTunPacket(BuildTunUDPPacket(theirVpn[0].Addr(), 80, myVpn[0].Addr(), 80, []byte("first")))

	// Route until the responder's TestReply arrives, holding it before delivery to myControl.
	r.RouteForAllExitFuncOrTimeout(3*time.Second, func(p *udp.Packet, receiver *nebula.Control) router.ExitType {
		if isTunnelData(p, receiver, theirControl) {
			dataBeforeConfirm++
		}
		if receiver == myControl && isType(p, header.Test) {
			heldConfirm = &udp.Packet{From: p.From, To: p.To, Data: append([]byte(nil), p.Data...)}
			return router.ExitNow
		}
		return router.KeepRouting
	})
	require.NotNil(t, heldConfirm, "responder never sent confirmation packet")
	assert.Zero(t, dataBeforeConfirm, "queued packet must not flush before confirmation")
	assert.Nil(t, myControl.GetHostInfoByVpnAddr(theirVpn[0].Addr(), false), "unconfirmed tunnel must not be in mainHostMap")
	assert.NotNil(t, myControl.GetHostInfoByVpnAddr(theirVpn[0].Addr(), true), "confirming handshake stays pending")

	// A second application packet arriving while confirming must also be queued, not transmitted.
	myControl.InjectTunPacket(BuildTunUDPPacket(theirVpn[0].Addr(), 80, myVpn[0].Addr(), 80, []byte("second")))
	r.RouteForAllExitFuncOrTimeout(50*time.Millisecond, func(p *udp.Packet, receiver *nebula.Control) router.ExitType {
		if isTunnelData(p, receiver, theirControl) {
			dataBeforeConfirm++
		}
		if receiver == myControl && isType(p, header.Test) {
			return router.Drop
		}
		return router.KeepRouting
	})
	assert.Zero(t, dataBeforeConfirm, "subsequent outbound traffic must also wait for confirmation")

	// Deliver the held confirmation packet: the tunnel promotes and both queued packets flush.
	myControl.InjectUDPPacket(heldConfirm)
	got := 0
	r.RouteForAllExitFuncOrTimeout(3*time.Second, func(p *udp.Packet, receiver *nebula.Control) router.ExitType {
		if isTunnelData(p, receiver, theirControl) {
			got++
			if got == 2 {
				return router.RouteAndExit
			}
		}
		return router.KeepRouting
	})
	require.Equal(t, 2, got, "both queued packets should flush after confirmation")
	assertUdpPacket(t, []byte("first"), theirControl.GetFromTun(true), myVpn[0].Addr(), theirVpn[0].Addr(), 80, 80)
	assertUdpPacket(t, []byte("second"), theirControl.GetFromTun(true), myVpn[0].Addr(), theirVpn[0].Addr(), 80, 80)
	assert.NotNil(t, myControl.GetHostInfoByVpnAddr(theirVpn[0].Addr(), false), "tunnel promoted to mainHostMap")
	assert.Empty(t, myControl.ListHostmapIndexes(true), "no pending index left behind")

	myControl.Stop()
	theirControl.Stop()
}

// TestHybridConfirmOnResponderData verifies that if the responder's TestReply is dropped,
// a real encrypted application data packet from the responder also confirms and promotes the initiator's tunnel and flushes its queued traffic.
func TestHybridConfirmOnResponderData(t *testing.T) {
	t.Parallel()
	myControl, theirControl, myVpn, theirVpn, _, _, r := newHybridPair(t, hybridConfig(), hybridConfig())
	defer r.RenderFlow()

	var droppedConfirm, dataBeforeConfirm int
	myControl.InjectTunPacket(BuildTunUDPPacket(theirVpn[0].Addr(), 80, myVpn[0].Addr(), 80, []byte("from initiator")))

	// Drop the responder's TestReply so myControl stays unconfirmed while theirControl is live.
	r.RouteForAllExitFuncOrTimeout(3*time.Second, func(p *udp.Packet, receiver *nebula.Control) router.ExitType {
		if isTunnelData(p, receiver, theirControl) {
			dataBeforeConfirm++
		}
		if receiver == myControl && isType(p, header.Test) {
			droppedConfirm++
			return router.ExitNow
		}
		return router.KeepRouting
	})
	require.Equal(t, 1, droppedConfirm)
	assert.Zero(t, dataBeforeConfirm)
	assert.Nil(t, myControl.GetHostInfoByVpnAddr(theirVpn[0].Addr(), false))

	// Responder sends real application data; drop any further Test packets to ensure data itself confirms.
	theirControl.InjectTunPacket(BuildTunUDPPacket(myVpn[0].Addr(), 80, theirVpn[0].Addr(), 80, []byte("from responder")))
	var gotFromResp, gotFromInit bool
	r.RouteForAllExitFuncOrTimeout(3*time.Second, func(p *udp.Packet, receiver *nebula.Control) router.ExitType {
		if isType(p, header.Test) {
			return router.Drop
		}
		if isTunnelData(p, receiver, myControl) {
			gotFromResp = true
		}
		if isTunnelData(p, receiver, theirControl) {
			gotFromInit = true
		}
		if gotFromResp && gotFromInit {
			return router.RouteAndExit
		}
		return router.KeepRouting
	})
	require.True(t, gotFromResp, "responder data never reached initiator")
	require.True(t, gotFromInit, "initiator queued data never flushed after responder data confirmed tunnel")
	assertUdpPacket(t, []byte("from responder"), myControl.GetFromTun(true), theirVpn[0].Addr(), myVpn[0].Addr(), 80, 80)
	assertUdpPacket(t, []byte("from initiator"), theirControl.GetFromTun(true), myVpn[0].Addr(), theirVpn[0].Addr(), 80, 80)
	assert.Empty(t, myControl.ListHostmapIndexes(true))

	myControl.Stop()
	theirControl.Stop()
}

// TestHybridMsg3DroppedRecovery drops the entire first msg3 attempt and verifies that the initiator holds queued traffic,
// retries msg3, receives the responder's confirmation, and then flushes its queued packet.
func TestHybridMsg3DroppedRecovery(t *testing.T) {
	t.Parallel()
	myControl, theirControl, myVpn, theirVpn, _, _, r := newHybridPair(t, hybridConfig(), hybridConfig())
	defer r.RenderFlow()

	var droppedMsg3, confirmed, dataBeforeConfirm int
	myControl.InjectTunPacket(BuildTunUDPPacket(theirVpn[0].Addr(), 80, myVpn[0].Addr(), 80, []byte("after msg3 retry")))
	require.True(t, routeUntilTunnelData(t, r, theirControl, 5*time.Second, func(p *udp.Packet, receiver *nebula.Control) router.ExitType {
		if isTunnelData(p, receiver, theirControl) && confirmed == 0 {
			dataBeforeConfirm++
		}
		if h, fh := handshakeOf(p); fh != nil && h.MessageCounter == 3 && fh.Index < 4 {
			// Drop the entire first msg3 burst (data + repair symbols 0..3).
			droppedMsg3++
			return router.Drop
		}
		if receiver == myControl && isType(p, header.Test) {
			confirmed++
		}
		return router.KeepRouting
	}), "tunnel never recovered from dropped msg3")

	assert.Positive(t, droppedMsg3, "first msg3 burst was dropped")
	assert.Positive(t, confirmed, "responder confirmed after retried msg3")
	assert.Zero(t, dataBeforeConfirm, "no queued data flushed before confirmation")
	assertUdpPacket(t, []byte("after msg3 retry"), theirControl.GetFromTun(true), myVpn[0].Addr(), theirVpn[0].Addr(), 80, 80)
	assertTunnel(t, myVpn[0].Addr(), theirVpn[0].Addr(), myControl, theirControl, r)

	myControl.Stop()
	theirControl.Stop()
}

func TestHybridRelays(t *testing.T) {
	t.Parallel()
	ca := newHybridCA(t)
	useRelays := hybridConfig()
	useRelays["relay"] = m{"use_relays": true}
	amRelay := hybridConfig()
	amRelay["relay"] = m{"am_relay": true}
	myControl, myVpnIpNet, _ := ca.server("me     ", "10.128.0.1/24", useRelays)
	relayControl, relayVpnIpNet, relayUdpAddr := ca.server("relay  ", "10.128.0.128/24", amRelay)
	theirControl, theirVpnIpNet, theirUdpAddr := ca.server("them   ", "10.128.0.2/24", useRelays)

	myControl.InjectLightHouseAddr(relayVpnIpNet[0].Addr(), relayUdpAddr)
	myControl.InjectRelays(theirVpnIpNet[0].Addr(), []netip.Addr{relayVpnIpNet[0].Addr()})
	relayControl.InjectLightHouseAddr(theirVpnIpNet[0].Addr(), theirUdpAddr)

	r := router.NewR(t, myControl, relayControl, theirControl)
	defer r.RenderFlow()

	myControl.Start()
	relayControl.Start()
	theirControl.Start()

	var relayedMsg3, relayedClassical int
	myControl.InjectTunPacket(BuildTunUDPPacket(theirVpnIpNet[0].Addr(), 80, myVpnIpNet[0].Addr(), 80, []byte("Hi from me")))
	require.True(t, routeUntilTunnelData(t, r, theirControl, 10*time.Second, func(p *udp.Packet, _ *nebula.Control) router.ExitType {
		if isRelayed(p) {
			if h, fh := handshakeOf(p); isHybrid(h) && fh != nil {
				assert.LessOrEqual(t, len(p.Data), fragment.MaxPacketLen+32, "a relayed fragment fits the IPv6 minimum MTU")
				if h.MessageCounter == 3 {
					relayedMsg3++
				}
			} else if h != nil {
				relayedClassical++
			}
		}
		return router.KeepRouting
	}), "tunnel never came up")

	assertUdpPacket(t, []byte("Hi from me"), theirControl.GetFromTun(true), myVpnIpNet[0].Addr(), theirVpnIpNet[0].Addr(), 80, 80)
	assert.Positive(t, relayedMsg3, "msg3 goes through the relay too")
	assert.Zero(t, relayedClassical)
	assert.Equal(t, hybridCurve, peerCurve(t, myControl, theirVpnIpNet[0].Addr()))
	r.RenderHostmaps("Final hostmaps", myControl, relayControl, theirControl)

	myControl.Stop()
	relayControl.Stop()
	theirControl.Stop()
}

// TestHybridBackToBack rebuilds the tunnel more times than the responder's per-source quota allows messages in
// progress, faster than its table expires entries. The repair fragments trailing each completed msg1 must not count
// against that quota, or later handshakes stall.
func TestHybridBackToBack(t *testing.T) {
	t.Parallel()
	myControl, theirControl, myVpn, theirVpn, _, theirUdp, r := newHybridPair(t, hybridConfig(), hybridConfig())
	defer r.RenderFlow()

	for i := range 6 {
		// Closing the last tunnel forgets the peer's address.
		myControl.InjectLightHouseAddr(theirVpn[0].Addr(), theirUdp)
		myControl.InjectTunPacket(BuildTunUDPPacket(theirVpn[0].Addr(), 80, myVpn[0].Addr(), 80, []byte("Hi from me")))
		require.True(t, routeUntilTunnelData(t, r, theirControl, 5*time.Second, nil), "tunnel %d never came up", i)
		theirControl.GetFromTun(true)
		// Let the trailing repair fragments land before tearing down.
		r.RouteForAllExitFuncOrTimeout(50*time.Millisecond, func(*udp.Packet, *nebula.Control) router.ExitType { return router.KeepRouting })

		assert.Equal(t, hybridCurve, peerCurve(t, myControl, theirVpn[0].Addr()), "tunnel %d is hybrid", i)
		assert.Equal(t, hybridCurve, peerCurve(t, theirControl, myVpn[0].Addr()), "tunnel %d is hybrid", i)

		myControl.CloseTunnel(theirVpn[0].Addr(), true)
		theirControl.CloseTunnel(myVpn[0].Addr(), true)
	}

	myControl.Stop()
	theirControl.Stop()
}

// TestHybridWrongResponder gives the initiator a stale address for its peer that belongs to another hybrid host now,
// so both answer its msg1. Their msg2 bursts interleave at the initiator and each must fill its own slot: the tunnel to
// the right host comes up within two attempts, one if its answer completes first and two if the other host's does,
// which the initiator blocks and retries past. A single slot that emptied on every FragID change would run to the
// handshake timeout.
func TestHybridWrongResponder(t *testing.T) {
	t.Parallel()
	ca := newHybridCA(t)
	myControl, myVpn, myUdp := ca.server("me", "10.128.0.1/24", hybridConfig())
	theirControl, theirVpn, theirUdp := ca.server("them", "10.128.0.2/24", hybridConfig())
	otherControl, otherVpn, otherUdp := ca.server("other", "10.128.0.3/24", hybridConfig())
	myControl.InjectLightHouseAddr(theirVpn[0].Addr(), otherUdp)
	myControl.InjectLightHouseAddr(theirVpn[0].Addr(), theirUdp)

	r := router.NewR(t, myControl, theirControl, otherControl)
	defer r.RenderFlow()
	myControl.Start()
	theirControl.Start()
	otherControl.Start()

	msg2ByFragID := map[uint32]int{}
	var classical []string
	myControl.InjectTunPacket(BuildTunUDPPacket(theirVpn[0].Addr(), 80, myVpn[0].Addr(), 80, []byte("Hi from me")))
	observe := func(p *udp.Packet, receiver *nebula.Control) {
		if h, fh := handshakeOf(p); h != nil {
			switch {
			case !isHybrid(h):
				classical = append(classical, fmt.Sprintf("counter=%d to=%s", h.MessageCounter, p.To))
			case fh == nil:
			case h.MessageCounter == 2 && receiver == myControl:
				msg2ByFragID[fh.FragID]++
			}
		}
	}
	require.True(t, routeUntilTunnelData(t, r, theirControl, 5*time.Second, func(p *udp.Packet, receiver *nebula.Control) router.ExitType {
		observe(p, receiver)
		return router.KeepRouting
	}), "tunnel never came up")
	// The right host's answer can complete the tunnel before the stale host's answer is routed.
	if len(msg2ByFragID) < 2 {
		r.RouteForAllExitFuncOrTimeout(time.Second, func(p *udp.Packet, receiver *nebula.Control) router.ExitType {
			observe(p, receiver)
			if len(msg2ByFragID) >= 2 {
				return router.RouteAndExit
			}
			return router.KeepRouting
		})
	}
	t.Logf("msg2 fragments by FragID: %v", msg2ByFragID)

	assertUdpPacket(t, []byte("Hi from me"), theirControl.GetFromTun(true), myVpn[0].Addr(), theirVpn[0].Addr(), 80, 80)
	assert.GreaterOrEqual(t, len(msg2ByFragID), 2, "both hosts answered")
	// A responder only resends msg2 when the initiator retries, so every FragID staying at one burst means each
	// interleaved answer completed in its own slot.
	for fragID, n := range msg2ByFragID {
		assert.LessOrEqual(t, n, 7+3, "responder %d had to resend msg2", fragID)
	}
	assert.Empty(t, classical, "a hybrid node never offers a classical attempt")

	assertHostInfoPair(t, myUdp, theirUdp, myVpn, theirVpn, myControl, theirControl)
	assertTunnel(t, myVpn[0].Addr(), theirVpn[0].Addr(), myControl, theirControl, r)
	assert.Nil(t, myControl.GetHostInfoByVpnAddr(otherVpn[0].Addr(), false), "no tunnel to the other host")
	assert.Empty(t, myControl.ListHostmapIndexes(true), "no pending index may outlive the handshake")

	myControl.Stop()
	theirControl.Stop()
	otherControl.Stop()
}

// relayedHybridNodes starts me, a relay and them, all hybrid, with me knowing them directly and through the relay.
func relayedHybridNodes(t *testing.T, mine m) (myControl, relayControl, theirControl *nebula.Control, myVpn, theirVpn []netip.Prefix, myUdp, theirUdp netip.AddrPort, r *router.R) {
	t.Helper()
	ca := newHybridCA(t)
	useRelays := mine
	useRelays["relay"] = m{"use_relays": true}
	theirs := hybridConfig()
	theirs["relay"] = m{"use_relays": true}
	amRelay := hybridConfig()
	amRelay["relay"] = m{"am_relay": true}
	myControl, myVpn, myUdp = ca.server("me     ", "10.128.0.1/24", useRelays)
	relayControl, relayVpn, relayUdp := ca.server("relay  ", "10.128.0.128/24", amRelay)
	theirControl, theirVpn, theirUdp = ca.server("them   ", "10.128.0.2/24", theirs)

	myControl.InjectLightHouseAddr(theirVpn[0].Addr(), theirUdp)
	myControl.InjectLightHouseAddr(relayVpn[0].Addr(), relayUdp)
	myControl.InjectRelays(theirVpn[0].Addr(), []netip.Addr{relayVpn[0].Addr()})
	relayControl.InjectLightHouseAddr(theirVpn[0].Addr(), theirUdp)

	r = router.NewR(t, myControl, relayControl, theirControl)
	myControl.Start()
	relayControl.Start()
	theirControl.Start()
	return
}

// TestHybridMsg2LostDirect loses every msg2 fragment the responder sends directly, as a responder answering from the
// wrong interface would. msg1 also reaches it through a relay, and that copy must be answered on the relay as soon as
// it completes, not refused because the direct copy was just answered.
func TestHybridMsg2LostDirect(t *testing.T) {
	t.Parallel()
	myControl, relayControl, theirControl, myVpn, theirVpn, _, theirUdp, r := relayedHybridNodes(t, hybridConfig())
	defer r.RenderFlow()

	var relayedMsg1, directMsg2, relayedMsg2 int
	myControl.InjectTunPacket(BuildTunUDPPacket(theirVpn[0].Addr(), 80, myVpn[0].Addr(), 80, []byte("Hi from me")))
	require.True(t, routeUntilTunnelData(t, r, theirControl, 10*time.Second, func(p *udp.Packet, receiver *nebula.Control) router.ExitType {
		h, fh := handshakeOf(p)
		if !isHybrid(h) || fh == nil {
			return router.KeepRouting
		}
		relayed := isRelayed(p)
		switch {
		case h.MessageCounter == 1 && relayed && receiver == theirControl:
			relayedMsg1++
		case h.MessageCounter == 2 && !relayed && p.From == theirUdp && receiver == myControl:
			directMsg2++
			return router.Drop
		case h.MessageCounter == 2 && relayed && receiver == myControl:
			relayedMsg2++
		}
		return router.KeepRouting
	}), "tunnel never came up")

	assertUdpPacket(t, []byte("Hi from me"), theirControl.GetFromTun(true), myVpn[0].Addr(), theirVpn[0].Addr(), 80, 80)
	assert.GreaterOrEqual(t, directMsg2, 9, "the direct answer was sent and lost")
	assert.GreaterOrEqual(t, relayedMsg2, 9, "the relayed copy of msg1 got its own answer")
	assert.LessOrEqual(t, relayedMsg1, 6+2, "the first copy of msg1 through the relay is answered, no relayed retry is needed")

	myControl.Stop()
	relayControl.Stop()
	theirControl.Stop()
}

// TestHybridOneWayDirect loses everything the responder sends directly, not just msg2, so only the relay carries
// anything back. msg3 comes by the relay, since that is where msg2 got through, and the responder must then send by the
// relay too: its confirmation, and its replies.
func TestHybridOneWayDirect(t *testing.T) {
	t.Parallel()
	mine := hybridConfig()
	// The relay takes about a second to come up in this harness; 8 retries make the handshake timeout 3.6s, which the
	// end of the test waits out.
	mine["handshakes"].(m)["retries"] = 8
	myControl, relayControl, theirControl, myVpn, theirVpn, _, theirUdp, r := relayedHybridNodes(t, mine)
	defer r.RenderFlow()

	oneWay := func(p *udp.Packet, receiver *nebula.Control) router.ExitType {
		if p.From == theirUdp && receiver == myControl {
			return router.Drop
		}
		return router.KeepRouting
	}

	myControl.InjectTunPacket(BuildTunUDPPacket(theirVpn[0].Addr(), 80, myVpn[0].Addr(), 80, []byte("Hi from me")))
	require.True(t, routeUntilTunnelData(t, r, theirControl, 10*time.Second, oneWay), "tunnel never came up")
	assertUdpPacket(t, []byte("Hi from me"), theirControl.GetFromTun(true), myVpn[0].Addr(), theirVpn[0].Addr(), 80, 80)

	theirControl.InjectTunPacket(BuildTunUDPPacket(myVpn[0].Addr(), 80, theirVpn[0].Addr(), 80, []byte("Hi from them")))
	require.True(t, routeUntilTunnelData(t, r, myControl, 3*time.Second, oneWay), "the reply never came back")
	assertUdpPacket(t, []byte("Hi from them"), myControl.GetFromTun(true), theirVpn[0].Addr(), myVpn[0].Addr(), 80, 80)

	// Well past the handshake timeout, the initiator must still have the tunnel.
	r.RouteForAllExitFuncOrTimeout(4*time.Second, oneWay)
	require.NotNil(t, myControl.GetHostInfoByVpnAddr(theirVpn[0].Addr(), false), "the initiator heard back, so it kept the tunnel")
	assert.Equal(t, hybridCurve, peerCurve(t, myControl, theirVpn[0].Addr()))

	myControl.Stop()
	relayControl.Stop()
	theirControl.Stop()
}

// TestHybridRelayPromotion has msg2 complete by the relay although the direct path works both ways, as it often does
// on real networks where the tunnel to the relay is already up and the direct path still needs a punch. Both ends
// start relayed, and the usual promotion moves them to direct.
func TestHybridRelayPromotion(t *testing.T) {
	t.Parallel()
	mine := hybridConfig()
	mine["counters"] = m{"try_promote": 5}
	myControl, relayControl, theirControl, myVpn, theirVpn, myUdp, theirUdp, r := relayedHybridNodes(t, mine)
	defer r.RenderFlow()
	t.Cleanup(func() {
		myControl.Stop()
		relayControl.Stop()
		theirControl.Stop()
	})

	myControl.InjectTunPacket(BuildTunUDPPacket(theirVpn[0].Addr(), 80, myVpn[0].Addr(), 80, []byte("first")))
	require.True(t, routeUntilTunnelData(t, r, theirControl, 10*time.Second, func(p *udp.Packet, receiver *nebula.Control) router.ExitType {
		if h, fh := handshakeOf(p); isHybrid(h) && fh != nil && h.MessageCounter == 2 && !isRelayed(p) && p.From == theirUdp && receiver == myControl {
			return router.Drop
		}
		return router.KeepRouting
	}), "tunnel never came up")
	theirControl.GetFromTun(true)

	theirs := theirControl.GetHostInfoByVpnAddr(myVpn[0].Addr(), false)
	require.NotNil(t, theirs)
	assert.False(t, theirs.CurrentRemote.IsValid(), "msg3 came by the relay, so the responder starts relayed")
	assert.Equal(t, hybridCurve, theirs.Cert.Curve())

	route := func(to *nebula.Control) bool {
		return routeUntilTunnelData(t, r, to, 300*time.Millisecond, nil)
	}
	var toThem, toMe int
	for range 20 {
		myControl.InjectTunPacket(BuildTunUDPPacket(theirVpn[0].Addr(), 80, myVpn[0].Addr(), 80, []byte("to them")))
		if route(theirControl) {
			theirControl.GetFromTun(true)
			toThem++
		}
		theirControl.InjectTunPacket(BuildTunUDPPacket(myVpn[0].Addr(), 80, theirVpn[0].Addr(), 80, []byte("to me")))
		if route(myControl) {
			myControl.GetFromTun(true)
			toMe++
		}
	}
	assert.Equal(t, 20, toThem)
	assert.Equal(t, 20, toMe)
	assert.Equal(t, theirUdp, myControl.GetHostInfoByVpnAddr(theirVpn[0].Addr(), false).CurrentRemote, "the initiator promoted to direct")
	assert.Equal(t, myUdp, theirControl.GetHostInfoByVpnAddr(myVpn[0].Addr(), false).CurrentRemote, "the responder promoted to direct")
}

// TestHybridHandshakeLoss drops data fragments of both messages; the repair fragments must carry the handshake without
// a retry.
func TestHybridHandshakeLoss(t *testing.T) {
	t.Parallel()
	myControl, theirControl, myVpn, theirVpn, _, _, r := newHybridPair(t, hybridConfig(), hybridConfig())
	defer r.RenderFlow()

	var msg1Fragments int
	dropped := 0
	myControl.InjectTunPacket(BuildTunUDPPacket(theirVpn[0].Addr(), 80, myVpn[0].Addr(), 80, []byte("Hi from me")))
	require.True(t, routeUntilTunnelData(t, r, theirControl, 5*time.Second, func(p *udp.Packet, _ *nebula.Control) router.ExitType {
		if h, fh := handshakeOf(p); isHybrid(h) && fh != nil {
			// Two data fragments of msg1, and the first of msg2.
			if (h.MessageCounter == 1 && int(fh.Index) < 2) || (h.MessageCounter == 2 && fh.Index == 0) {
				dropped++
				return router.Drop
			}
			if h.MessageCounter == 1 {
				msg1Fragments++
			}
		}
		return router.KeepRouting
	}), "tunnel never came up")

	assertUdpPacket(t, []byte("Hi from me"), theirControl.GetFromTun(true), myVpn[0].Addr(), theirVpn[0].Addr(), 80, 80)
	assert.Equal(t, 3, dropped)
	assert.Equal(t, 6+2-2, msg1Fragments, "the first attempt should succeed from repair fragments, with no retry")
	assertTunnel(t, myVpn[0].Addr(), theirVpn[0].Addr(), myControl, theirControl, r)

	myControl.Stop()
	theirControl.Stop()
}

// TestHybridResendFreshSymbols loses the responder's whole first msg2. The initiator's retry offers fresh msg1 symbols,
// the pending responder recognises the repeat and resends msg2 with symbols it has not sent before.
func TestHybridResendFreshSymbols(t *testing.T) {
	t.Parallel()
	myControl, theirControl, myVpn, theirVpn, _, _, r := newHybridPair(t, hybridConfig(), hybridConfig())
	defer r.RenderFlow()

	var firstMsg2, freshMsg2, freshMsg1 int
	fragIDs := map[uint32]bool{}
	myControl.InjectTunPacket(BuildTunUDPPacket(theirVpn[0].Addr(), 80, myVpn[0].Addr(), 80, []byte("Hi from me")))
	require.True(t, routeUntilTunnelData(t, r, theirControl, 10*time.Second, func(p *udp.Packet, _ *nebula.Control) router.ExitType {
		h, fh := handshakeOf(p)
		switch {
		case fh != nil && h.MessageCounter == 2 && fh.Index < 10:
			fragIDs[fh.FragID] = true
			firstMsg2++
			return router.Drop
		case fh != nil && h.MessageCounter == 2:
			fragIDs[fh.FragID] = true
			freshMsg2++
		case fh != nil && h.MessageCounter == 1 && fh.Index >= 11:
			freshMsg1++
		}
		return router.KeepRouting
	}), "tunnel never came up")

	assertUdpPacket(t, []byte("Hi from me"), theirControl.GetFromTun(true), myVpn[0].Addr(), theirVpn[0].Addr(), 80, 80)
	assert.Equal(t, 10, firstMsg2, "the first msg2 is 7 data and 3 repair fragments")
	assert.Positive(t, freshMsg1, "the retry offers fresh msg1 symbols")
	assert.Positive(t, freshMsg2, "the resend offers fresh msg2 symbols")
	assert.Len(t, fragIDs, 1, "the retry is answered by the same pending responder, not a second one")
	assertTunnel(t, myVpn[0].Addr(), theirVpn[0].Addr(), myControl, theirControl, r)
	assert.Empty(t, theirControl.ListHostmapIndexes(true))

	myControl.Stop()
	theirControl.Stop()
}

// TestHybridTimeoutReleasesIndexes lets a hybrid handshake time out, and checks no index is left behind on either side.
func TestHybridTimeoutReleasesIndexes(t *testing.T) {
	t.Parallel()
	mine := hybridConfig()
	mine["handshakes"].(m)["retries"] = 2
	theirs := hybridConfig()
	theirs["handshakes"].(m)["retries"] = 2
	myControl, theirControl, myVpn, theirVpn, _, _, r := newHybridPair(t, mine, theirs)
	defer r.RenderFlow()

	var tally hybridTally
	myControl.InjectTunPacket(BuildTunUDPPacket(theirVpn[0].Addr(), 80, myVpn[0].Addr(), 80, []byte("Hi from me")))
	r.RouteForAllExitFuncOrTimeout(1500*time.Millisecond, func(p *udp.Packet, receiver *nebula.Control) router.ExitType {
		tally.observe(p)
		// msg1 gets through, every answer is lost.
		if receiver == myControl {
			return router.Drop
		}
		return router.KeepRouting
	})

	assert.Positive(t, tally.hybrid)
	assert.Nil(t, myControl.GetHostInfoByVpnAddr(theirVpn[0].Addr(), true), "the handshake should have timed out")
	assert.Empty(t, myControl.ListHostmapIndexes(true))
	assert.Empty(t, theirControl.ListHostmapIndexes(true), "the pending responder expired")

	myControl.Stop()
	theirControl.Stop()
}

// TestHybridCookieUnderLoad floods the responder with msg1 fragments from spoofed sources until it demands cookies,
// then checks a real initiator picks up the cookie and still completes the hybrid handshake.
func TestHybridCookieUnderLoad(t *testing.T) {
	t.Parallel()
	myControl, theirControl, myVpn, theirVpn, _, theirUdp, r := newHybridPair(t, hybridConfig(), hybridConfig())
	defer r.RenderFlow()

	// Half of the 1024 entry table is the cookie threshold. Stopping exactly there keeps them from answering the
	// spoofed sources, which the router cannot reach.
	t.Log("Flood them with the first fragment of msg1s nobody will finish")
	for i := range 512 {
		from := netip.AddrPortFrom(netip.AddrFrom4([4]byte{198, 18, byte(i >> 8), byte(i)}), 4242)
		pkt := header.Encode(make([]byte, header.Len, header.Len+2000), header.Version, header.Handshake, header.HandshakeIXHybrid, 0, 1)
		s, err := fragment.NewSender(append(pkt, make([]byte, 2000)...), uint32(i+1))
		require.NoError(t, err)
		pkts, _, err := s.Attempt(0)
		require.NoError(t, err)
		theirControl.InjectUDPPacket(&udp.Packet{From: from, To: theirUdp, Data: pkts[0]})
	}

	var cookieReplies, msg2, withCookie int
	myControl.InjectTunPacket(BuildTunUDPPacket(theirVpn[0].Addr(), 80, myVpn[0].Addr(), 80, []byte("Hi from me")))
	require.True(t, routeUntilTunnelData(t, r, theirControl, 5*time.Second, func(p *udp.Packet, _ *nebula.Control) router.ExitType {
		if h, fh := handshakeOf(p); isHybrid(h) {
			switch {
			case h.MessageCounter == 0:
				cookieReplies++
			case h.MessageCounter == 2:
				msg2++
			case fh != nil && fh.HasCookie():
				withCookie++
			}
		}
		return router.KeepRouting
	}), "tunnel never came up")

	assertUdpPacket(t, []byte("Hi from me"), theirControl.GetFromTun(true), myVpn[0].Addr(), theirVpn[0].Addr(), 80, 80)
	assert.Positive(t, cookieReplies, "a loaded responder asks for a cookie")
	assert.Positive(t, withCookie, "the initiator resends with it")
	assert.Positive(t, msg2, "and the handshake completes")
	assertTunnel(t, myVpn[0].Addr(), theirVpn[0].Addr(), myControl, theirControl, r)

	myControl.Stop()
	theirControl.Stop()
}

// TestHybridCrossingHandshakes has both peers initiate ix_hybrid simultaneously. Both must converge on a working
// hybrid tunnel with no pending indexes left behind on either side.
func TestHybridCrossingHandshakes(t *testing.T) {
	t.Parallel()
	myControl, theirControl, myVpn, theirVpn, myUdp, _, r := newHybridPair(t, hybridConfig(), hybridConfig())
	defer r.RenderFlow()
	theirControl.InjectLightHouseAddr(myVpn[0].Addr(), myUdp)

	myControl.InjectTunPacket(BuildTunUDPPacket(theirVpn[0].Addr(), 80, myVpn[0].Addr(), 80, []byte("Hi from me")))
	theirControl.InjectTunPacket(BuildTunUDPPacket(myVpn[0].Addr(), 80, theirVpn[0].Addr(), 80, []byte("Hi from them")))

	var gotMe, gotThem bool
	deadline := time.Now().Add(5 * time.Second)
	for (!gotMe || !gotThem) && time.Now().Before(deadline) {
		r.RouteForAllExitFuncOrTimeout(100*time.Millisecond, func(*udp.Packet, *nebula.Control) router.ExitType {
			return router.KeepRouting
		})
		if !gotMe {
			if p := theirControl.GetFromTun(false); p != nil {
				assertUdpPacket(t, []byte("Hi from me"), p, myVpn[0].Addr(), theirVpn[0].Addr(), 80, 80)
				gotMe = true
			}
		}
		if !gotThem {
			if p := myControl.GetFromTun(false); p != nil {
				assertUdpPacket(t, []byte("Hi from them"), p, theirVpn[0].Addr(), myVpn[0].Addr(), 80, 80)
				gotThem = true
			}
		}
	}
	require.True(t, gotMe, "their side never received packet from me")
	require.True(t, gotThem, "my side never received packet from them")

	// Let any in-flight confirmation settle.
	r.RouteForAllExitFuncOrTimeout(150*time.Millisecond, func(*udp.Packet, *nebula.Control) router.ExitType {
		return router.KeepRouting
	})

	assertTunnel(t, myVpn[0].Addr(), theirVpn[0].Addr(), myControl, theirControl, r)
	assert.Equal(t, hybridCurve, peerCurve(t, myControl, theirVpn[0].Addr()))
	assert.Equal(t, hybridCurve, peerCurve(t, theirControl, myVpn[0].Addr()))

	myControl.Stop()
	theirControl.Stop()
}

// TestHybridWrongResponderPreservesTunnel verifies that when a stale address for "them" points to "other" (with whom
// we already have a healthy tunnel), rejecting "other"'s msg2 sends neither msg3 nor CloseTunnel to "other", leaving
// the pre-existing tunnel to "other" completely intact.
func TestHybridWrongResponderPreservesTunnel(t *testing.T) {
	t.Parallel()
	ca := newHybridCA(t)
	myControl, myVpn, _ := ca.server("me", "10.128.0.1/24", hybridConfig())
	theirControl, theirVpn, theirUdp := ca.server("them", "10.128.0.2/24", hybridConfig())
	otherControl, otherVpn, otherUdp := ca.server("other", "10.128.0.3/24", hybridConfig())

	myControl.InjectLightHouseAddr(otherVpn[0].Addr(), otherUdp)
	r := router.NewR(t, myControl, theirControl, otherControl)
	defer r.RenderFlow()
	myControl.Start()
	theirControl.Start()
	otherControl.Start()

	// Establish a healthy tunnel with "other" first.
	myControl.InjectTunPacket(BuildTunUDPPacket(otherVpn[0].Addr(), 80, myVpn[0].Addr(), 80, []byte("Hi other")))
	require.True(t, routeUntilTunnelData(t, r, otherControl, 5*time.Second, nil), "tunnel to other never came up")
	assertUdpPacket(t, []byte("Hi other"), otherControl.GetFromTun(true), myVpn[0].Addr(), otherVpn[0].Addr(), 80, 80)
	otherBefore := otherControl.GetHostInfoByVpnAddr(myVpn[0].Addr(), false)
	require.NotNil(t, otherBefore)

	// Now give "me" a stale address for "them" pointing to "other", and drop "them"'s first msg2 so "other"'s msg2
	// is guaranteed to land first and trigger the wrong-host path.
	myControl.InjectLightHouseAddr(theirVpn[0].Addr(), otherUdp)
	myControl.InjectLightHouseAddr(theirVpn[0].Addr(), theirUdp)

	var closeToOther, msg3ToOther int
	droppedFirstThemMsg2 := false
	myControl.InjectTunPacket(BuildTunUDPPacket(theirVpn[0].Addr(), 80, myVpn[0].Addr(), 80, []byte("Hi them")))
	require.True(t, routeUntilTunnelData(t, r, theirControl, 5*time.Second, func(p *udp.Packet, receiver *nebula.Control) router.ExitType {
		if receiver == otherControl {
			if isType(p, header.CloseTunnel) {
				closeToOther++
			}
			if h, _ := handshakeOf(p); h != nil && h.MessageCounter == 3 {
				msg3ToOther++
			}
		}
		if h, _ := handshakeOf(p); h != nil && h.MessageCounter == 2 && p.From == theirUdp && !droppedFirstThemMsg2 {
			droppedFirstThemMsg2 = true
			return router.Drop
		}
		return router.KeepRouting
	}), "tunnel to them never came up")
	assertUdpPacket(t, []byte("Hi them"), theirControl.GetFromTun(true), myVpn[0].Addr(), theirVpn[0].Addr(), 80, 80)

	assert.Zero(t, closeToOther, "wrong 3-message responder must not receive CloseTunnel")
	assert.Zero(t, msg3ToOther, "wrong 3-message responder must not receive msg3")

	otherAfter := otherControl.GetHostInfoByVpnAddr(myVpn[0].Addr(), false)
	require.NotNil(t, otherAfter)
	assert.Equal(t, otherBefore.LocalIndex, otherAfter.LocalIndex, "existing tunnel to other must stay untouched")
	assertTunnel(t, myVpn[0].Addr(), otherVpn[0].Addr(), myControl, otherControl, r)
	assertTunnel(t, myVpn[0].Addr(), theirVpn[0].Addr(), myControl, theirControl, r)

	myControl.Stop()
	theirControl.Stop()
	otherControl.Stop()
}

// TestHybridResponderExpiresWhileConfirming verifies that if the responder loses its pending state while the
// initiator is confirming (e.g., restart or shorter timeout), the responder's RecvError tears down the initiator's
// unconfirmed tunnel and cleans up its confirming index well before the initiator's own timeout.
func TestHybridResponderExpiresWhileConfirming(t *testing.T) {
	t.Parallel()
	mine := hybridConfig()
	mine["handshakes"].(m)["retries"] = 6 // ~2.1s timeout
	theirs := hybridConfig()
	theirs["handshakes"].(m)["retries"] = 1 // ~100ms timeout
	myControl, theirControl, myVpn, theirVpn, _, _, r := newHybridPair(t, mine, theirs)
	defer r.RenderFlow()

	var recvErrors int
	myControl.InjectTunPacket(BuildTunUDPPacket(theirVpn[0].Addr(), 80, myVpn[0].Addr(), 80, []byte("Hi from me")))
	r.RouteForAllExitFuncOrTimeout(1500*time.Millisecond, func(p *udp.Packet, _ *nebula.Control) router.ExitType {
		if h, _ := handshakeOf(p); h != nil && h.MessageCounter == 3 {
			return router.Drop
		}
		if isType(p, header.RecvError) {
			recvErrors++
		}
		return router.KeepRouting
	})

	assert.Positive(t, recvErrors, "expired responder should send RecvError on confirming TestRequest")
	assert.Nil(t, myControl.GetHostInfoByVpnAddr(theirVpn[0].Addr(), false), "initiator closed unconfirmed tunnel on RecvError")
	assert.Empty(t, myControl.ListHostmapIndexes(true), "confirming index cleaned up after tunnel close")
	assert.Empty(t, theirControl.ListHostmapIndexes(true))

	myControl.Stop()
	theirControl.Stop()
}

// TestHybridLateFragments captures fragments from msg1, msg2, and msg3 during a normal handshake and injects them
// after the tunnel is established. Late fragments must not disrupt the live tunnel, leak pending indexes, or
// trigger any outbound response packets.
func TestHybridLateFragments(t *testing.T) {
	t.Parallel()
	myControl, theirControl, myVpn, theirVpn, myUdp, theirUdp, r := newHybridPair(t, hybridConfig(), hybridConfig())
	defer r.RenderFlow()

	var lateMsg1, lateMsg2, lateMsg3 *udp.Packet
	clonePkt := func(p *udp.Packet) *udp.Packet {
		return &udp.Packet{From: p.From, To: p.To, Data: append([]byte(nil), p.Data...)}
	}

	myControl.InjectTunPacket(BuildTunUDPPacket(theirVpn[0].Addr(), 80, myVpn[0].Addr(), 80, []byte("Hi from me")))
	require.True(t, routeUntilTunnelData(t, r, theirControl, 5*time.Second, func(p *udp.Packet, _ *nebula.Control) router.ExitType {
		if h, fh := handshakeOf(p); fh != nil {
			switch {
			case h.MessageCounter == 1 && lateMsg1 == nil:
				lateMsg1 = clonePkt(p)
			case h.MessageCounter == 2 && lateMsg2 == nil:
				lateMsg2 = clonePkt(p)
			case h.MessageCounter == 3 && lateMsg3 == nil:
				lateMsg3 = clonePkt(p)
			}
		}
		return router.KeepRouting
	}), "tunnel never came up")
	assertUdpPacket(t, []byte("Hi from me"), theirControl.GetFromTun(true), myVpn[0].Addr(), theirVpn[0].Addr(), 80, 80)

	// Drain confirmation and trailing repair fragments.
	r.RouteForAllExitFuncOrTimeout(150*time.Millisecond, func(*udp.Packet, *nebula.Control) router.ExitType {
		return router.KeepRouting
	})
	require.NotNil(t, lateMsg1)
	require.NotNil(t, lateMsg2)
	require.NotNil(t, lateMsg3)

	myBefore := myControl.GetHostInfoByVpnAddr(theirVpn[0].Addr(), false)
	theirBefore := theirControl.GetHostInfoByVpnAddr(myVpn[0].Addr(), false)
	require.NotNil(t, myBefore)
	require.NotNil(t, theirBefore)
	require.Empty(t, myControl.ListHostmapIndexes(true))
	require.Empty(t, theirControl.ListHostmapIndexes(true))

	// Inject the late fragments from all three handshake stages.
	theirControl.InjectUDPPacket(&udp.Packet{From: myUdp, To: theirUdp, Data: lateMsg1.Data})
	myControl.InjectUDPPacket(&udp.Packet{From: theirUdp, To: myUdp, Data: lateMsg2.Data})
	theirControl.InjectUDPPacket(&udp.Packet{From: myUdp, To: theirUdp, Data: lateMsg3.Data})

	var emitted int
	r.RouteForAllExitFuncOrTimeout(150*time.Millisecond, func(*udp.Packet, *nebula.Control) router.ExitType {
		emitted++
		return router.KeepRouting
	})
	assert.Zero(t, emitted, "late single fragments must not trigger any outbound response or amplification")

	assert.Empty(t, myControl.ListHostmapIndexes(true), "no pending index leaked on initiator")
	assert.Empty(t, theirControl.ListHostmapIndexes(true), "no pending index leaked on responder")
	assert.Equal(t, myBefore.LocalIndex, myControl.GetHostInfoByVpnAddr(theirVpn[0].Addr(), false).LocalIndex)
	assert.Equal(t, theirBefore.LocalIndex, theirControl.GetHostInfoByVpnAddr(myVpn[0].Addr(), false).LocalIndex)
	assertTunnel(t, myVpn[0].Addr(), theirVpn[0].Addr(), myControl, theirControl, r)

	myControl.Stop()
	theirControl.Stop()
}

// TestHybridAmplificationBounds verifies end-to-end that unauthenticated or spoofed handshake traffic cannot cause
// disproportionate outbound traffic:
//   - responder msg2 bytes stay within the 3x amplification bound of received msg1 bytes,
//   - fewer than K replayed msg1 fragments from a spoofed source draw zero bytes, and K fragments stay within 3x,
//   - a forged cookie reply from an off-path spoofed IP draws zero bytes toward that IP,
//   - garbage packets targeting a pending responder's index draw zero bytes.
func TestHybridAmplificationBounds(t *testing.T) {
	t.Parallel()
	ca := newHybridCA(t)
	myControl, myVpn, myUdp := ca.server("me", "10.128.0.1/24", hybridConfig())
	theirControl, theirVpn, theirUdp := ca.server("them", "10.128.0.2/24", hybridConfig())
	bystanderControl, _, bystanderUdp := ca.server("bystander", "10.128.0.3/24", hybridConfig())
	myControl.InjectLightHouseAddr(theirVpn[0].Addr(), theirUdp)

	r := router.NewR(t, myControl, theirControl, bystanderControl)
	defer r.RenderFlow()
	myControl.Start()
	theirControl.Start()
	bystanderControl.Start()

	var (
		msg1RxBytes   int
		msg2TxBytes   int
		msg1Frags     [][]byte
		responderIdx  uint32
		initiatorIdx  uint32
		checkedCookie bool
		toVictimBytes int
	)

	myControl.InjectTunPacket(BuildTunUDPPacket(theirVpn[0].Addr(), 80, myVpn[0].Addr(), 80, []byte("Hi from me")))
	require.True(t, routeUntilTunnelData(t, r, theirControl, 5*time.Second, func(p *udp.Packet, receiver *nebula.Control) router.ExitType {
		if receiver == bystanderControl {
			toVictimBytes += len(p.Data)
			return router.Drop
		}
		if h, fh := handshakeOf(p); fh != nil {
			switch h.MessageCounter {
			case 1:
				msg1RxBytes += len(p.Data)
				msg1Frags = append(msg1Frags, append([]byte(nil), p.Data...))
				initiatorIdx = fh.FragID
				if !checkedCookie {
					// Inject a forged cookie reply from an off-path bystander IP while msg1 is in flight.
					checkedCookie = true
					cookie := make([]byte, header.Len, header.Len+fragment.CookieLen)
					header.Encode(cookie, header.Version, header.Handshake, header.HandshakeIXHybridFragmented, initiatorIdx, 0)
					cookie = append(cookie, make([]byte, fragment.CookieLen)...)
					myControl.InjectUDPPacket(&udp.Packet{From: bystanderUdp, To: myUdp, Data: cookie})
				}
			case 2:
				msg2TxBytes += len(p.Data)
				responderIdx = fh.FragID
			}
		}
		return router.KeepRouting
	}), "tunnel never came up")
	assertUdpPacket(t, []byte("Hi from me"), theirControl.GetFromTun(true), myVpn[0].Addr(), theirVpn[0].Addr(), 80, 80)

	// Drain trailing repair/confirm packets.
	r.RouteForAllExitFuncOrTimeout(150*time.Millisecond, func(p *udp.Packet, receiver *nebula.Control) router.ExitType {
		if receiver == bystanderControl {
			toVictimBytes += len(p.Data)
			return router.Drop
		}
		if h, fh := handshakeOf(p); fh != nil && h.MessageCounter == 2 {
			msg2TxBytes += len(p.Data)
		}
		return router.KeepRouting
	})

	require.Positive(t, msg1RxBytes)
	require.Positive(t, msg2TxBytes)
	assert.LessOrEqual(t, msg2TxBytes, 3*msg1RxBytes, "responder msg2 must stay within 3x amplification budget")
	assert.Zero(t, toVictimBytes, "forged cookie reply from an off-path IP must not reflect msg1 to it")

	// Replay msg1 fragments from a spoofed IP: K-1 fragments must draw zero bytes, and K fragments stay within 3x.
	require.GreaterOrEqual(t, len(msg1Frags), 6, "need at least K=6 msg1 fragments")
	var spoofedRx, spoofedTx int
	for i := range 5 {
		spoofedRx += len(msg1Frags[i])
		theirControl.InjectUDPPacket(&udp.Packet{From: bystanderUdp, To: theirUdp, Data: msg1Frags[i]})
	}
	r.RouteForAllExitFuncOrTimeout(100*time.Millisecond, func(p *udp.Packet, receiver *nebula.Control) router.ExitType {
		if receiver == bystanderControl {
			spoofedTx += len(p.Data)
			return router.Drop
		}
		return router.KeepRouting
	})
	assert.Zero(t, spoofedTx, "fewer than K replayed msg1 fragments must draw zero bytes")

	// Send the K-th fragment; the responder resends msg2 within the 3x budget.
	spoofedRx += len(msg1Frags[5])
	theirControl.InjectUDPPacket(&udp.Packet{From: bystanderUdp, To: theirUdp, Data: msg1Frags[5]})
	r.RouteForAllExitFuncOrTimeout(150*time.Millisecond, func(p *udp.Packet, receiver *nebula.Control) router.ExitType {
		if receiver == bystanderControl {
			spoofedTx += len(p.Data)
			return router.Drop
		}
		return router.KeepRouting
	})
	assert.Positive(t, spoofedTx, "K replayed fragments should get the cached msg2")
	assert.LessOrEqual(t, spoofedTx, 3*spoofedRx, "replayed msg1 response must stay within 3x amplification budget")

	// Garbage packet targeting the responder's index must draw zero bytes.
	garbage := make([]byte, header.Len+128)
	header.Encode(garbage, header.Version, header.Handshake, header.HandshakeIXHybrid, responderIdx, 3)
	var garbageTx int
	theirControl.InjectUDPPacket(&udp.Packet{From: bystanderUdp, To: theirUdp, Data: garbage})
	r.RouteForAllExitFuncOrTimeout(100*time.Millisecond, func(p *udp.Packet, receiver *nebula.Control) router.ExitType {
		if receiver == bystanderControl {
			garbageTx += len(p.Data)
			return router.Drop
		}
		return router.KeepRouting
	})
	assert.Zero(t, garbageTx, "spoofed garbage continuation packet must draw zero bytes")

	myControl.Stop()
	theirControl.Stop()
	bystanderControl.Stop()
}
