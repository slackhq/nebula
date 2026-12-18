//go:build e2e_testing
// +build e2e_testing

package e2e

import (
	"net/netip"
	"testing"
	"time"

	"github.com/slackhq/nebula"
	"github.com/slackhq/nebula/cert"
	"github.com/slackhq/nebula/cert_test"
	"github.com/slackhq/nebula/e2e/router"
	"github.com/slackhq/nebula/udp"
)

// TestRelayOverStaleTerminalRelay verifies that a relay host can carry
// forwarding traffic between peer A and peer B even if it previously held a
// terminal relay to A via B (keyed by A on B's HostInfo).
//
// Previously, terminal and forwarding relays shared RelayState.relayForByAddr.
// A leftover terminal entry on HostInfo(B) for A was mistakenly reused when A
// later asked the relay to forward traffic to B, causing packets returning from
// B to hit a TerminalType entry and be dropped.
func TestRelayOverStaleTerminalRelay(t *testing.T) {
	t.Parallel()
	ca, _, caKey, _ := cert_test.NewTestCaCert(cert.Version1, cert.Curve_CURVE25519, time.Now(), time.Now().Add(10*time.Minute), nil, nil, []string{})

	peerBControl, peerBVpnIpNet, peerBUdpAddr, _ := newSimpleServer(cert.Version1, ca, caKey, "peerB  ", "10.128.0.2/24",
		m{"relay": m{"am_relay": true, "use_relays": true}})
	peerB := peerBVpnIpNet[0].Addr()

	relayControl, relayVpnIpNet, relayUdpAddr, _ := newSimpleServer(cert.Version1, ca, caKey, "relay  ", "10.128.0.128/24",
		m{"relay": m{"am_relay": true, "use_relays": true}})
	relay := relayVpnIpNet[0].Addr()

	myControl, myVpnIpNet, myUdpAddr, _ := newSimpleServer(cert.Version1, ca, caKey, "me     ", "10.128.0.1/24",
		m{"relay": m{"use_relays": true}})
	me := myVpnIpNet[0].Addr()

	// Everyone knows peerB's direct address; relay knows peerB can relay to me,
	// and me knows relay can relay to peerB.
	myControl.InjectLightHouseAddr(peerB, peerBUdpAddr)
	relayControl.InjectLightHouseAddr(peerB, peerBUdpAddr)
	relayControl.InjectRelays(me, []netip.Addr{peerB})
	peerBControl.InjectLightHouseAddr(me, myUdpAddr)
	peerBControl.InjectLightHouseAddr(relay, relayUdpAddr)

	r := router.NewR(t, myControl, relayControl, peerBControl)
	defer r.RenderFlow()

	myControl.Start()
	relayControl.Start()
	peerBControl.Start()

	between := func(p *udp.Packet, c *nebula.Control, a netip.AddrPort, ac *nebula.Control, b netip.AddrPort, bc *nebula.Control) bool {
		return (c == ac && p.From == b) || (c == bc && p.From == a)
	}
	deliver := func(what string, from *nebula.Control, fromAddr netip.Addr, to *nebula.Control, toAddr netip.Addr, block func(*udp.Packet, *nebula.Control) bool) {
		t.Helper()
		t.Log(what)
		from.InjectTunPacket(BuildTunUDPPacket(toAddr, 80, fromAddr, 80, []byte(what)))
		exit := func(p *udp.Packet, c *nebula.Control) router.ExitType {
			if block(p, c) {
				return router.Drop
			}
			return router.KeepRouting
		}
		deadline := time.Now().Add(20 * time.Second)
		for time.Now().Before(deadline) {
			r.RouteForAllExitFuncOrTimeout(200*time.Millisecond, exit)
			if p := to.GetFromTun(false); p != nil {
				assertUdpPacket(t, []byte(what), p, fromAddr, toAddr, 80, 80)
				return
			}
		}
		t.Fatalf("%s: never delivered", what)
	}

	// 1. relay reaches me only through peerB, leaving a Terminal relay on
	//    relay's HostInfo(peerB) keyed by me.
	blockMeRelay := func(p *udp.Packet, c *nebula.Control) bool {
		return between(p, c, myUdpAddr, myControl, relayUdpAddr, relayControl)
	}
	deliver("me to peerB directly", myControl, me, peerBControl, peerB, blockMeRelay)
	deliver("relay to me through peerB", relayControl, relay, myControl, me, blockMeRelay)
	if hi := relayControl.GetHostInfoByVpnAddr(me, false); hi == nil || hi.CurrentRemote.IsValid() {
		t.Fatal("relay should reach me only through peerB")
	}

	// 2. me and relay now establish a direct tunnel while peerB is unreachable.
	relayControl.CloseTunnel(me, true)
	myControl.CloseTunnel(relay, true)
	myControl.InjectLightHouseAddr(relay, relayUdpAddr)
	deliver("me to relay directly", myControl, me, relayControl, relay, func(p *udp.Packet, c *nebula.Control) bool {
		return c == peerBControl || p.From == peerBUdpAddr
	})
	if hi := relayControl.GetHostInfoByVpnAddr(me, false); hi == nil || !hi.CurrentRemote.IsValid() {
		t.Fatal("relay should now hold a direct tunnel to me")
	}

	// 3. me loses its direct path to peerB and asks relay to carry it to peerB.
	//    relay must install a Forwarding half on HostInfo(peerB) under me
	//    without colliding with the Terminal relay already present there.
	myControl.CloseTunnel(peerB, true)
	peerBControl.CloseTunnel(me, true)
	myControl.InjectRelays(peerB, []netip.Addr{relay})
	deliver("me to peerB through relay", myControl, me, peerBControl, peerB, func(p *udp.Packet, c *nebula.Control) bool {
		return between(p, c, myUdpAddr, myControl, peerBUdpAddr, peerBControl)
	})

	r.RenderHostmaps("Final hostmaps", myControl, relayControl, peerBControl)
}
