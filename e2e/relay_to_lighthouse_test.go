//go:build e2e_testing
// +build e2e_testing

package e2e

import (
	"testing"
	"time"

	"github.com/slackhq/nebula"
	"github.com/slackhq/nebula/cert"
	"github.com/slackhq/nebula/cert_test"
	"github.com/slackhq/nebula/e2e/router"
	"github.com/slackhq/nebula/udp"
)

// TestRelayToALighthouse verifies that a lighthouse with no direct path can
// still be reached through one of the node's own configured relay.relays.
//
// Relays for a peer are normally learned from a lighthouse response, but
// lighthouses are never queried about other lighthouses and never advertise
// relays for themselves, so without falling back to relay.relays a lighthouse
// behind a blocked direct path was unreachable.
func TestRelayToALighthouse(t *testing.T) {
	t.Parallel()
	ca, _, caKey, _ := cert_test.NewTestCaCert(cert.Version1, cert.Curve_CURVE25519, time.Now(), time.Now().Add(10*time.Minute), nil, nil, []string{})

	lhControl, lhVpnIpNet, lhUdpAddr, _ := newSimpleServer(cert.Version1, ca, caKey, "lh     ", "10.128.0.2/24",
		m{"lighthouse": m{"am_lighthouse": true}, "relay": m{"use_relays": true}})
	helperControl, helperVpnIpNet, helperUdpAddr, _ := newSimpleServer(cert.Version1, ca, caKey, "helper ", "10.128.0.128/24",
		m{"relay": m{"am_relay": true}})
	lhAddr := lhVpnIpNet[0].Addr().String()
	helperAddr := helperVpnIpNet[0].Addr()
	myControl, myVpnIpNet, myUdpAddr, _ := newSimpleServer(cert.Version1, ca, caKey, "me     ", "10.128.0.1/24", m{
		"static_host_map": m{lhAddr: []string{lhUdpAddr.String()}},
		"lighthouse":      m{"hosts": []string{lhAddr}},
		"relay":           m{"use_relays": true, "relays": []string{helperAddr.String()}},
	})

	// me can reach helper and helper can reach the lighthouse; nobody tells me
	// that the lighthouse is reachable through helper.
	myControl.InjectLightHouseAddr(helperAddr, helperUdpAddr)
	helperControl.InjectLightHouseAddr(lhVpnIpNet[0].Addr(), lhUdpAddr)

	r := router.NewR(t, myControl, helperControl, lhControl)
	defer r.RenderFlow()

	myControl.Start()
	helperControl.Start()
	lhControl.Start()

	// Blackhole the direct path between me and the lighthouse.
	blackhole := func(p *udp.Packet, c *nebula.Control) router.ExitType {
		if (c == lhControl && p.From == myUdpAddr) || (c == myControl && p.From == lhUdpAddr) {
			return router.Drop
		}
		return router.KeepRouting
	}

	t.Log("Reach the lighthouse through a relay from local relay.relays config")
	myControl.InjectTunPacket(BuildTunUDPPacket(lhVpnIpNet[0].Addr(), 80, myVpnIpNet[0].Addr(), 80, []byte("Hi lighthouse")))

	deadline := time.Now().Add(20 * time.Second)
	var p []byte
	for p == nil && time.Now().Before(deadline) {
		r.RouteForAllExitFuncOrTimeout(200*time.Millisecond, blackhole)
		p = lhControl.GetFromTun(false)
	}
	if p == nil {
		t.Fatal("the lighthouse was never reached through the relay")
	}
	assertUdpPacket(t, []byte("Hi lighthouse"), p, myVpnIpNet[0].Addr(), lhVpnIpNet[0].Addr(), 80, 80)

	r.RenderHostmaps("Final hostmaps", myControl, helperControl, lhControl)
}
