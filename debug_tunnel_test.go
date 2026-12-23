package nebula

import (
	"log/slog"
	"net/netip"
	"testing"

	"github.com/stretchr/testify/assert"
)

func TestHostMatcher(t *testing.T) {
	host := netip.MustParseAddr("10.0.0.2")
	host6 := netip.MustParseAddr("fd00::2")
	other := netip.MustParseAddr("10.0.0.3")
	remote := netip.MustParseAddrPort("192.0.2.2:4242")
	relay := netip.MustParseAddrPort("192.0.2.9:4242")

	hm := newHostMatcher(host)
	match := func(args ...any) bool {
		return hm.match(slog.Group("", args...).Value.Group())
	}

	assert.False(t, match("vpnAddr", other))
	assert.False(t, match("error", "something"))
	assert.False(t, match("from", ViaSender{UdpAddr: remote}), "not known to be the host's yet")

	assert.True(t, match("vpnAddr", host))
	assert.True(t, match("vpnAddrs", []netip.Addr{other, host}))
	assert.True(t, match("hostMap", m{"vpnAddrs": []netip.Addr{host}}))

	// A relay's own line that mentions the host must not make the relay's address the host's
	assert.True(t, match("vpnAddrs", []netip.Addr{other}, "relayTo", host, "from", ViaSender{UdpAddr: relay}))
	assert.True(t, match("vpnAddrs", []netip.Addr{host}, "from", ViaSender{UdpAddr: relay, IsRelayed: true}))
	assert.False(t, match("from", ViaSender{UdpAddr: relay}))

	// A handshake sent to an address makes a failure from it the host's
	assert.True(t, match("vpnAddrs", []netip.Addr{host}, "udpAddrs", []netip.AddrPort{remote}))
	assert.True(t, match("from", ViaSender{UdpAddr: remote}, "error", "bad handshake"))
	assert.True(t, match("udpAddr", remote))
	assert.False(t, match("vpnAddrs", []netip.Addr{other}, "udpAddr", remote), "it says it is about another host")

	assert.False(t, match("vpnAddr", host6))
	hm.learn([]netip.Addr{host, host6}, nil)
	assert.True(t, match("vpnAddr", host6))
}
