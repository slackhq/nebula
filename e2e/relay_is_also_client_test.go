//go:build e2e_testing
// +build e2e_testing

package e2e

import (
	"net/netip"
	"testing"
	"time"

	"github.com/slackhq/nebula/cert"
	"github.com/slackhq/nebula/cert_test"
	"github.com/slackhq/nebula/e2e/router"
)

// TestRelayIsAlsoAClient verifies that a node with relay.am_relay enabled can
// both forward traffic for other peers and reach an unreachable peer through
// another relay of its own.
func TestRelayIsAlsoAClient(t *testing.T) {
	t.Parallel()
	ca, _, caKey, _ := cert_test.NewTestCaCert(cert.Version1, cert.Curve_CURVE25519, time.Now(), time.Now().Add(10*time.Minute), nil, nil, []string{})

	// "me" forwards for "guest" -> "helper" while also needing "helper" to
	// reach "them" (to whom "me" has no direct path).
	myControl, myVpnIpNet, myUdpAddr, _ := newSimpleServer(cert.Version1, ca, caKey, "me     ", "10.128.0.1/24",
		m{"relay": m{"am_relay": true, "use_relays": true}})
	helperControl, helperVpnIpNet, helperUdpAddr, _ := newSimpleServer(cert.Version1, ca, caKey, "helper ", "10.128.0.128/24",
		m{"relay": m{"am_relay": true}})
	theirControl, theirVpnIpNet, theirUdpAddr, _ := newSimpleServer(cert.Version1, ca, caKey, "them   ", "10.128.0.2/24",
		m{"relay": m{"use_relays": true}})
	guestControl, guestVpnIpNet, _, _ := newSimpleServer(cert.Version1, ca, caKey, "guest  ", "10.128.0.3/24",
		m{"relay": m{"use_relays": true}})

	// me knows how to reach helper, and knows them is reachable through helper.
	// me is never told a direct address for them.
	myControl.InjectLightHouseAddr(helperVpnIpNet[0].Addr(), helperUdpAddr)
	myControl.InjectRelays(theirVpnIpNet[0].Addr(), []netip.Addr{helperVpnIpNet[0].Addr()})
	helperControl.InjectLightHouseAddr(theirVpnIpNet[0].Addr(), theirUdpAddr)

	// guest has no direct address for helper and reaches helper through me.
	guestControl.InjectLightHouseAddr(myVpnIpNet[0].Addr(), myUdpAddr)
	guestControl.InjectRelays(helperVpnIpNet[0].Addr(), []netip.Addr{myVpnIpNet[0].Addr()})

	r := router.NewR(t, myControl, helperControl, theirControl, guestControl)
	defer r.RenderFlow()

	myControl.Start()
	helperControl.Start()
	theirControl.Start()
	guestControl.Start()

	t.Log("A node that is itself a relay reaches a peer through another relay")
	myControl.InjectTunPacket(BuildTunUDPPacket(theirVpnIpNet[0].Addr(), 80, myVpnIpNet[0].Addr(), 80, []byte("Hi from a relay")))

	p := r.RouteForAllUntilTxTun(theirControl)
	assertUdpPacket(t, []byte("Hi from a relay"), p, myVpnIpNet[0].Addr(), theirVpnIpNet[0].Addr(), 80, 80)

	t.Log("The same relay node simultaneously forwards traffic for a third peer")
	guestControl.InjectTunPacket(BuildTunUDPPacket(helperVpnIpNet[0].Addr(), 80, guestVpnIpNet[0].Addr(), 80, []byte("Hi via relay")))

	p = r.RouteForAllUntilTxTun(helperControl)
	assertUdpPacket(t, []byte("Hi via relay"), p, guestVpnIpNet[0].Addr(), helperVpnIpNet[0].Addr(), 80, 80)

	r.RenderHostmaps("Final hostmaps", myControl, helperControl, theirControl, guestControl)
}
