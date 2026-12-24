package nebula

import (
	"net/netip"
	"testing"

	"github.com/slackhq/nebula/config"
	"github.com/slackhq/nebula/test"
	"github.com/stretchr/testify/require"
)

// newLHHostUpdateFrom sends a host update from a peer holding every address in vpnAddrs, as a peer
// with a multi-network v2 cert does. vpnAddrs must be sorted the way cert networks are.
func newLHHostUpdateFrom(fromAddr netip.AddrPort, vpnAddrs []netip.Addr, addrs []netip.AddrPort, lhh *LightHouseHandler) {
	req := &NebulaMeta{
		Type:    NebulaMeta_HostUpdateNotification,
		Details: &NebulaMetaDetails{VpnAddr: netAddrToProtoAddr(vpnAddrs[0])},
	}
	for _, v := range addrs {
		req.Details.V4AddrPorts = append(req.Details.V4AddrPorts, netAddrToProtoV4AddrPort(v.Addr(), v.Port()))
	}
	b, err := req.Marshal()
	if err != nil {
		panic(err)
	}
	lhh.HandleRequest(fromAddr, vpnAddrs, b, &testEncWriter{})
}

// registerMoved does what the lighthouse does when a (re)started peer connects: the handshake
// responder picks the peer's RemoteList with QueryCache and rewrites its vpnAddrs, then the peer's
// first host update arrives.
func registerMoved(lh *LightHouse, lhh *LightHouseHandler, from netip.AddrPort, vpnAddrs []netip.Addr) {
	lh.QueryCache(vpnAddrs).RefreshFromHandshake(vpnAddrs)
	newLHHostUpdateFrom(from, vpnAddrs, []netip.AddrPort{from}, lhh)
}

func newMovedAddrLighthouse(t *testing.T) (*LightHouse, *LightHouseHandler) {
	l := test.NewLogger()
	c := config.NewC(l)
	c.Settings["lighthouse"] = map[string]any{"am_lighthouse": true}
	c.Settings["listen"] = map[string]any{"port": 4242}
	cs := testCertState(netip.MustParsePrefix("10.128.0.1/24"), netip.MustParsePrefix("fd00::1/64"))
	lh, err := NewLightHouseFromConfig(t.Context(), l, c, cs, nil, nil)
	require.NoError(t, err)
	lh.ifce = &mockEncWriter{}
	return lh, lh.NewRequestHandler()
}

var (
	movedB4    = netip.MustParseAddr("10.128.0.2")
	movedC4    = netip.MustParseAddr("10.128.0.3")
	movedD4    = netip.MustParseAddr("10.128.0.4")
	movedB6    = netip.MustParseAddr("fd00::2") // the address that moves from B to C
	movedC6    = netip.MustParseAddr("fd00::3")
	movedBUdp  = netip.MustParseAddrPort("1.0.0.2:4242")
	movedCUdp  = netip.MustParseAddrPort("1.0.0.3:4242")
	movedDUdp  = netip.MustParseAddrPort("1.0.0.4:4242")
	movedCAddr = []netip.Addr{movedC4, movedB6, movedC6} // C's addrs after the move, in cert order
)

// queryMoved asks the lighthouse about addr on behalf of D and returns the underlay addrs it answered with.
func queryMoved(lhh *LightHouseHandler, addr netip.Addr) []*V4AddrPort {
	r := newLHHostRequest(movedDUdp, movedD4, addr, lhh)
	if r.msg == nil {
		return nil
	}
	return r.msg.Details.V4AddrPorts
}

// An address moving between hosts needs a restart on both: nebula refuses a reload that changes
// the cert's networks. A clean shutdown sends CloseTunnel and the lighthouse evicts the host's addrs
// (closeTunnel -> DeleteVpnAddrs), but only once no tunnel holds any of them: unlockedDeleteHostInfo
// reports false while another host's tunnel holds a shared addr. After fd00::2 moves from B to C,
// every one of C's addrs must lead to C, whatever order the hosts restart in.
func TestLighthouse_MovedAddr(t *testing.T) {
	evictB := func(lh *LightHouse) { lh.DeleteVpnAddrs([]netip.Addr{movedB4, movedB6}) }
	registerB := func(lh *LightHouse, lhh *LightHouseHandler) {
		registerMoved(lh, lhh, movedBUdp, []netip.Addr{movedB4})
	}
	restartC := func(lh *LightHouse, lhh *LightHouseHandler) {
		lh.DeleteVpnAddrs([]netip.Addr{movedC4, movedC6})
		registerMoved(lh, lhh, movedCUdp, movedCAddr)
	}

	tests := []struct {
		name string
		move func(lh *LightHouse, lhh *LightHouseHandler)
	}{
		{"B restarts then C", func(lh *LightHouse, lhh *LightHouseHandler) {
			evictB(lh)
			registerB(lh, lhh)
			restartC(lh, lhh)
		}},
		// C's tunnel already holds fd00::2 when B's old tunnel closes, so B is not evicted.
		{"C restarts then B", func(lh *LightHouse, lhh *LightHouseHandler) {
			restartC(lh, lhh)
			registerB(lh, lhh)
		}},
		// B never closes its tunnel, and C holding fd00::2 keeps its eviction from ever running.
		{"B dies silently, C restarts", restartC},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			lh, lhh := newMovedAddrLighthouse(t)
			registerMoved(lh, lhh, movedBUdp, []netip.Addr{movedB4, movedB6})
			registerMoved(lh, lhh, movedCUdp, []netip.Addr{movedC4, movedC6})

			tt.move(lh, lhh)
			// C's next periodic update, so nothing depends on update timing.
			newLHHostUpdateFrom(movedCUdp, movedCAddr, []netip.AddrPort{movedCUdp}, lhh)

			for _, addr := range movedCAddr {
				t.Run(addr.String(), func(t *testing.T) {
					assertIp4InArray(t, queryMoved(lhh, addr), movedCUdp)
				})
			}
		})
	}
}
