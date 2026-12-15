package nebula

import (
	"net/netip"
	"testing"

	"github.com/rcrowley/go-metrics"
	"github.com/slackhq/nebula/header"
	"github.com/slackhq/nebula/test"
	"github.com/stretchr/testify/assert"
)

func TestCachePacketRespectsConfiguredLimit(t *testing.T) {
	l := test.NewLogger()
	m := &cachedPacketMetrics{
		sent:    metrics.NewCounter(),
		dropped: metrics.NewCounter(),
	}
	hh := &HandshakeHostInfo{
		hostinfo:       &HostInfo{vpnAddrs: []netip.Addr{netip.MustParseAddr("10.0.0.11")}},
		maxPacketStore: 3,
	}

	for i := range 5 {
		hh.cachePacket(l, header.Message, 0, []byte{byte(i)}, nil, m)
	}

	assert.Len(t, hh.packetStore, 3, "the queue must stop at the configured ceiling")
	assert.Equal(t, int64(2), m.dropped.Count(), "packets past the ceiling must be counted as dropped")
}

func TestCachePacketFallsBackToDefault(t *testing.T) {
	l := test.NewLogger()
	m := &cachedPacketMetrics{
		sent:    metrics.NewCounter(),
		dropped: metrics.NewCounter(),
	}
	hh := &HandshakeHostInfo{
		hostinfo: &HostInfo{vpnAddrs: []netip.Addr{netip.MustParseAddr("10.0.0.11")}},
	}

	for i := range DefaultHandshakeCachedPackets + 2 {
		hh.cachePacket(l, header.Message, 0, []byte{byte(i)}, nil, m)
	}

	assert.Len(t, hh.packetStore, DefaultHandshakeCachedPackets)
	assert.Equal(t, int64(2), m.dropped.Count())
}
