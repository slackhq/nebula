package nebula

import (
	"io"
	"log/slog"
	"net/netip"
	"testing"

	"github.com/slackhq/nebula/commands"
	"github.com/slackhq/nebula/firewall"
	"github.com/slackhq/nebula/logging"
	"github.com/slackhq/nebula/test"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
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

// TestDebugOnlyBuildsTheWatchedHostsLines sends a bad packet from two hosts through the
// packet path. match runs once for every record that is built.
func TestDebugOnlyBuildsTheWatchedHostsLines(t *testing.T) {
	watched := &HostInfo{vpnAddrs: []netip.Addr{netip.MustParseAddr("10.0.0.2")}}
	other := &HostInfo{vpnAddrs: []netip.Addr{netip.MustParseAddr("10.0.0.3")}}

	tap := &logging.Tap{}
	f := &Interface{l: slog.New(tap.Handler(logging.NewHandler(io.Discard)))}
	hm := newHostMatcher(watched.vpnAddrs[0])
	built := 0
	sub := tap.Subscribe(func(attrs []slog.Attr) bool { built++; return hm.match(attrs) }, 1)
	defer sub.Close()
	sub.Narrow(hm.hosts())

	rxc := &rxContext{fwPacket: &firewall.ParsedPacket{}}
	f.handleOutsideMessagePacket(other, 1, []byte{0}, rxc)
	assert.Equal(t, 0, built)

	f.handleOutsideMessagePacket(watched, 1, []byte{0}, rxc)
	assert.Equal(t, 1, built)
	assert.Equal(t, "Error while validating inbound packet", (<-sub.Events()).Msg)
}

func TestDebugDuration(t *testing.T) {
	f := tunnelFixture(t)
	f.myVpnAddrsTable = f.pki.getCertState().myVpnAddrsTable
	f.hostMap = newHostMap(test.NewLogger())
	f.handshakeManager = NewHandshakeManager(test.NewLogger(), f.hostMap, nil, nil, defaultHandshakeConfig)
	cmd := debugCommand(&logging.Tap{}, f)

	fl, _ := cmd.Flags()
	assert.Equal(t, "30s", fl.Lookup("duration").DefValue)

	run := func(duration string) (commands.Result, []string) {
		var msgs []string
		res, err := commands.InvokeStream(t.Context(), commands.Request{
			Command: cmd,
			Params:  map[string]string{"duration": duration},
			Args:    []string{"10.0.0.2"},
		}, func(v any) error {
			msgs = append(msgs, v.(logging.Event).Msg)
			return nil
		})
		require.NoError(t, err)
		return res, msgs
	}

	for _, d := range []string{"0", "-1s"} {
		res, msgs := run(d)
		assert.False(t, res.OK)
		assert.Contains(t, res.Reason, "greater than 0")
		assert.Empty(t, msgs)
	}

	res, msgs := run("10ms")
	assert.True(t, res.OK)
	assert.Equal(t, []string{"No tunnel", "Stopping, use -duration to run for longer"}, msgs)
}
