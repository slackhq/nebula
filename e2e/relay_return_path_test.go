//go:build e2e_testing

package e2e

import (
	"net/netip"
	"testing"
	"time"

	"github.com/slackhq/nebula"
	"github.com/slackhq/nebula/cert"
	"github.com/slackhq/nebula/cert_test"
	"github.com/slackhq/nebula/e2e/router"
	"github.com/slackhq/nebula/header"
	"github.com/slackhq/nebula/udp"
	"github.com/stretchr/testify/require"
)

func TestMixedHandshakeRelayReturnPath(t *testing.T) {
	t.Parallel()
	for _, name := range []string{"restored direct", "native roam", "relay drops replies", "relay drops requests", "silent relay"} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			testMixedHandshakeRelayReturnPath(t, name)
		})
	}
}

func testMixedHandshakeRelayReturnPath(t *testing.T, name string) {
	now := time.Now()
	ca, _, key, _ := cert_test.NewTestCaCert(cert.Version2, cert.Curve_CURVE25519, now, now.Add(10*time.Minute), nil, nil, nil)
	config := m{
		"relay":  m{"use_relays": true},
		"timers": m{"connection_alive_interval": 600, "pending_deletion_interval": 600},
	}
	initiator, initiatorNets, initiatorUDP, _ := newSimpleServer(cert.Version2, ca, key, "initiator", "10.128.0.1/24", config)
	responder, responderNets, responderUDP, _ := newSimpleServer(cert.Version2, ca, key, "responder", "10.128.0.2/24", config)
	relay, relayNets, relayUDP, _ := newSimpleServer(cert.Version2, ca, key, "relay", "10.128.0.128/24", m{"relay": m{"am_relay": true}})
	initiatorVPN, responderVPN, relayVPN := initiatorNets[0].Addr(), responderNets[0].Addr(), relayNets[0].Addr()

	initiator.InjectLightHouseAddr(relayVPN, relayUDP)
	initiator.InjectLightHouseAddr(responderVPN, responderUDP)
	initiator.InjectRelays(responderVPN, []netip.Addr{relayVPN})
	relay.InjectLightHouseAddr(responderVPN, responderUDP)

	r := router.NewR(t, initiator, responder, relay)
	t.Cleanup(r.RenderFlow)
	for _, node := range []*nebula.Control{initiator, responder, relay} {
		node.Start()
		t.Cleanup(node.Stop)
	}

	blockDirect := true
	directProbeSize := -1
	route := func(match router.ExitFunc) bool {
		return r.RouteForAllExitFuncOrTimeout(8*time.Second, func(p *udp.Packet, receiver *nebula.Control) router.ExitType {
			if blockDirect && p.From == responderUDP && receiver == initiator {
				var h header.H
				if h.Parse(p.Data) == nil && h.Type == header.Test && h.Subtype == header.TestRequest {
					directProbeSize = len(p.Data) - header.Len - 16
				}
				return router.Drop
			}
			return match(p, receiver)
		})
	}
	send := func(from, to *nebula.Control, payload string) {
		from.InjectTunPacket(BuildTunUDPPacket(to.GetVpnAddrs()[0], 80, from.GetVpnAddrs()[0], 80, []byte(payload)))
	}
	receive := func(from, to *nebula.Control, payload string) {
		t.Helper()
		select {
		case p := <-to.GetTunTxChan():
			assertUdpPacket(t, []byte(payload), p, from.GetVpnAddrs()[0], to.GetVpnAddrs()[0], 80, 80)
		case <-time.After(4 * time.Second):
			t.Fatalf("no TUN delivery for %q", payload)
		}
	}
	receiveDirect := func(payload string) {
		t.Helper()
		require.True(t, route(func(p *udp.Packet, receiver *nebula.Control) router.ExitType {
			var h header.H
			if receiver == responder && p.From == initiator.GetUDPAddr() && h.Parse(p.Data) == nil &&
				h.Type == header.Message && h.Subtype == header.MessageNone {
				return router.RouteAndExit
			}
			return router.KeepRouting
		}))
		receive(initiator, responder, payload)
	}
	relayFrame := func(p *udp.Packet, typ header.MessageType, subtype header.MessageSubType) bool {
		if p.From != relayUDP {
			return false
		}
		var outer, inner header.H
		return outer.Parse(p.Data) == nil && outer.Type == header.Message && outer.Subtype == header.MessageRelay &&
			inner.Parse(p.Data[header.Len:]) == nil && inner.Type == typ && inner.Subtype == subtype
	}
	deliverToResponder := func(payload string) {
		t.Helper()
		send(initiator, responder, payload)
		require.True(t, route(func(p *udp.Packet, receiver *nebula.Control) router.ExitType {
			if receiver == responder && relayFrame(p, header.Message, header.MessageNone) {
				return router.RouteAndExit
			}
			return router.KeepRouting
		}), "initiator did not send its data through the relay")
		receive(initiator, responder, payload)
	}
	returnData := func(payload string, wantRelay bool) {
		t.Helper()
		send(responder, initiator, payload)
		var usedRelay bool
		require.True(t, r.RouteForAllExitFuncOrTimeout(8*time.Second, func(p *udp.Packet, receiver *nebula.Control) router.ExitType {
			if receiver != initiator {
				return router.KeepRouting
			}
			if relayFrame(p, header.Message, header.MessageNone) {
				usedRelay = true
				return router.RouteAndExit
			}
			var h header.H
			if p.From == responderUDP && h.Parse(p.Data) == nil && h.Type == header.Message && h.Subtype == header.MessageNone {
				if blockDirect {
					return router.ExitNow
				}
				return router.RouteAndExit
			}
			if blockDirect && p.From == responderUDP {
				return router.Drop
			}
			return router.KeepRouting
		}), "responder emitted no return data")
		require.Equal(t, wantRelay, usedRelay)
		if wantRelay || !blockDirect {
			receive(responder, initiator, payload)
		}
	}
	checkWithRelay := func(dropRequest, dropReply bool) {
		t.Helper()
		require.True(t, responder.CheckTunnelTraffic(initiatorVPN))
		directProbeSize = -1
		var probeSize int
		require.True(t, route(func(p *udp.Packet, receiver *nebula.Control) router.ExitType {
			if receiver == initiator && relayFrame(p, header.Test, header.TestRequest) {
				probeSize = len(p.Data) - header.MaxOverhead
				if dropRequest {
					return router.ExitNow
				}
			}
			if receiver == responder && relayFrame(p, header.Test, header.TestReply) && len(p.Data) > header.MaxOverhead {
				if dropReply {
					return router.ExitNow
				}
				return router.RouteAndExit
			}
			return router.KeepRouting
		}), "responder did not probe the relay")
		require.Zero(t, directProbeSize, "direct Test probe must be empty")
		require.Equal(t, 16, probeSize)
	}

	deliverToResponder("initial relayed delivery")
	info := responder.GetHostInfoByVpnAddr(initiatorVPN, false)
	require.NotNil(t, info)
	require.Equal(t, initiatorUDP, info.CurrentRemote, "the direct initiation arrived first")
	require.False(t, initiator.GetHostInfoByVpnAddr(responderVPN, false).CurrentRemote.IsValid())

	dropRequest, dropReply := name == "relay drops requests", name == "relay drops replies"
	checkWithRelay(dropRequest, dropReply)
	if !dropReply {
		deliverToResponder("fresh relayed data")
	}
	require.True(t, responder.CheckTunnelTraffic(initiatorVPN))
	if dropRequest || dropReply {
		returnData("unconfirmed relay", false)
		return
	}
	returnData("confirmed relay", true)
	require.Equal(t, info.LocalIndex, responder.GetHostInfoByVpnAddr(initiatorVPN, false).LocalIndex)

	switch name {
	case "restored direct":
		deliverToResponder("relay traffic before direct recovery")
		blockDirect = false
		require.True(t, responder.CheckTunnelTraffic(initiatorVPN))
		require.True(t, route(func(p *udp.Packet, receiver *nebula.Control) router.ExitType {
			var h header.H
			if receiver == responder && p.From == initiatorUDP && h.Parse(p.Data) == nil &&
				h.Type == header.Test && h.Subtype == header.TestReply && len(p.Data) == header.Len+16 {
				return router.RouteAndExit
			}
			return router.KeepRouting
		}), "direct Test was not answered")
		send(initiator, responder, "direct input")
		receiveDirect("direct input")
		returnData("confirmed direct", false)
	case "native roam":
		blockDirect = false
		roamed := netip.AddrPortFrom(initiatorUDP.Addr(), initiatorUDP.Port()+1)
		initiator.SetUDPAddr(roamed)
		r.AddRoute(roamed.Addr(), roamed.Port(), initiator)
		initiator.SetRemoteForTunnel(responderVPN, responderUDP)
		send(initiator, responder, "roamed input")
		receiveDirect("roamed input")
		require.Equal(t, roamed, responder.GetHostInfoByVpnAddr(initiatorVPN, false).CurrentRemote)
		returnData("return to roamed endpoint", false)
	case "silent relay":
		require.True(t, responder.CheckTunnelTraffic(initiatorVPN))
		returnData("relay without fresh data", false)
	}
	require.Equal(t, info.LocalIndex, responder.GetHostInfoByVpnAddr(initiatorVPN, false).LocalIndex)
}
