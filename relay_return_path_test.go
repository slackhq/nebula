package nebula

import (
	"log/slog"
	"net/netip"
	"testing"

	"github.com/slackhq/nebula/config"
	"github.com/stretchr/testify/require"
)

func TestRelayReturnPathEvidence(t *testing.T) {
	addr := netip.MustParseAddrPort("192.0.2.12:4242")
	other := netip.MustParseAddrPort("192.0.2.12:4243")
	relay := netip.MustParseAddr("10.0.0.128")
	h := &HostInfo{vpnAddrs: []netip.Addr{netip.MustParseAddr("10.0.0.1")}}
	h.remote.Store(&addr)
	path := &relayReturnPath{direct: addr}
	h.returnPath.Store(path)
	allowed := &RemoteAllowList{}
	relayed := ViaSender{UdpAddr: addr, IsRelayed: true}

	candidate, _ := path.check()
	require.False(t, candidate.IsValid())
	path.seenRelay = relay
	_, first := path.check()
	path.seenRelay = relay
	_, next := path.check()
	require.Equal(t, addr, h.reportedRemote(), "inbound data alone is insufficient")
	require.NotEqual(t, first, next)
	require.False(t, h.observeReturnReply(relayed, first[:], allowed), "a reply to an earlier probe")
	sameLength := next
	sameLength[0] ^= 1
	require.False(t, h.observeReturnReply(relayed, sameLength[:], allowed), "same length, other bytes")
	require.False(t, h.observeReturnReply(relayed, next[:8], allowed), "a truncated value")
	require.False(t, h.observeReturnReply(relayed, nil, allowed), "an empty reply")

	seen := map[[legacyTestEchoLimit]byte]bool{first: true}
	for range 20 {
		require.False(t, seen[next], "every relay probe carries a fresh value")
		seen[next] = true
		require.True(t, h.observeReturnReply(relayed, next[:], allowed))
		previous := next
		path.seenRelay = relay
		_, next = path.check()
		require.NotNil(t, path.selectedRelay.Load())
		require.Equal(t, relay, *path.selectedRelay.Load())
		require.False(t, h.reportedRemote().IsValid())
		require.False(t, h.observeReturnReply(relayed, previous[:], allowed), "an answered value presented again")
	}

	peer := &HostInfo{vpnAddrs: []netip.Addr{netip.MustParseAddr("10.0.0.2")}}
	peer.remote.Store(&other)
	peerPath := &relayReturnPath{direct: other}
	peer.returnPath.Store(peerPath)
	peerPath.seenRelay = relay
	_, peerValue := peerPath.check()
	require.False(t, h.observeReturnReply(relayed, peerValue[:], allowed), "another tunnel's probe")
	require.False(t, peer.observeReturnReply(relayed, next[:], allowed), "another tunnel's probe")
	require.True(t, peer.observeReturnReply(ViaSender{UdpAddr: other}, peerValue[:], allowed), "an intact direct echo of a relayed probe")

	cfg := config.NewC(slog.Default())
	require.NoError(t, cfg.LoadString("lighthouse:\n  remote_allow_list:\n    192.0.2.0/24: false\n"))
	denied, err := NewRemoteAllowListFromConfig(cfg, "lighthouse.remote_allow_list", "lighthouse.remote_allow_ranges")
	require.NoError(t, err)
	require.False(t, h.observeReturnReply(relayed, nil, allowed))
	require.False(t, h.observeReturnReply(ViaSender{UdpAddr: other}, nil, allowed))
	require.False(t, h.observeReturnReply(ViaSender{UdpAddr: addr}, nil, denied))
	require.True(t, h.observeReturnReply(ViaSender{UdpAddr: addr}, nil, allowed))
	require.False(t, h.observeReturnReply(ViaSender{UdpAddr: addr}, nil, allowed))
	require.Equal(t, addr, h.reportedRemote())

	path.seenRelay = relay
	_, next = path.check()
	require.True(t, h.observeReturnReply(relayed, next[:], allowed))
	path.seenRelay = relay
	_, next = path.check()
	require.False(t, h.reportedRemote().IsValid())
	require.True(t, h.observeReturnReply(relayed, next[:], allowed))
	path.check()
	require.Equal(t, addr, h.reportedRemote(), "relay echo alone is insufficient")
}
