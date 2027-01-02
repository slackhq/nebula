package nebula

// A running flow is checked again when the peer has a new certificate.

import (
	"bytes"
	"net/netip"
	"testing"
	"time"

	"github.com/gaissmai/bart"
	"github.com/slackhq/nebula/cert"
	"github.com/slackhq/nebula/firewall"
	"github.com/slackhq/nebula/iputil"
	"github.com/slackhq/nebula/test"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// peerCertHost is the same host after a handshake with a certificate that has the fingerprint and the groups.
func peerCertHost(fingerprint string, groups ...string) *HostInfo {
	tbl := new(bart.Lite)
	tbl.Insert(netip.MustParsePrefix("1.1.1.1/8"))
	network := netip.MustParsePrefix("1.2.3.4/24")
	c := cert.CachedCertificate{
		Certificate: &dummyCert{name: "host1", networks: []netip.Prefix{network}, groups: groups,
			issuer: "signer-shasum"},
		InvertedGroups: map[string]struct{}{},
		Fingerprint:    fingerprint,
	}
	for _, g := range groups {
		c.InvertedGroups[g] = struct{}{}
	}
	h := &HostInfo{ConnectionState: &ConnectionState{peerCert: &c}, vpnAddrs: []netip.Addr{network.Addr()}}
	h.buildNetworks(tbl, c.Certificate)
	return h
}

// peerCertFirewall allows TCP from the group "managed", and each outgoing packet.
func peerCertFirewall(t *testing.T, h *HostInfo) *Firewall {
	fw := NewFirewall(test.NewLoggerWithOutput(&bytes.Buffer{}), time.Minute, time.Minute, time.Minute,
		h.ConnectionState.peerCert.Certificate)
	require.NoError(t, fw.AddRule(false, firewall.ProtoAny, 0, 0, []string{}, "any", "", "", "", ""))
	require.NoError(t, fw.AddRule(true, iputil.IPProtocolTCP, 0, 0, []string{"managed"}, "", "", "", "", ""))
	return fw
}

func peerCertPacket() firewall.Packet {
	return firewall.Packet{LocalAddr: netip.MustParseAddr("1.2.3.4"), RemoteAddr: netip.MustParseAddr("1.2.3.4"),
		Protocol: iputil.IPProtocolTCP, RemotePort: 40000, LocalPort: 22}
}

func TestConntrackPeerCert_RemovedGroupStopsTheFlow(t *testing.T) {
	for _, first := range []bool{true, false} { // the direction of the first packet after the handshake
		cp := cert.NewCAPool()
		before, after := peerCertHost("a", "managed"), peerCertHost("b", "restricted")
		fw := peerCertFirewall(t, before)
		p := peerCertPacket()
		require.NoError(t, fw.Drop(p, true, before, cp, nil), "request in")
		require.NoError(t, fw.Drop(p, false, before, cp, nil), "reply out")

		assert.ErrorIs(t, fw.Drop(p, first, after, cp, nil), ErrNoMatchingRule, "incoming %v", first)
		assert.ErrorIs(t, fw.Drop(p, !first, after, cp, nil), ErrNoMatchingRule, "incoming %v", !first)
		assert.ErrorIs(t, fw.Drop(p, first, after, cp, nil), ErrNoMatchingRule, "incoming %v again", first)

		// A third certificate with the group allows the flow again.
		again := peerCertHost("c", "managed")
		assert.NoError(t, fw.Drop(p, first, again, cp, nil), "the group is back")
		assert.NoError(t, fw.Drop(p, !first, again, cp, nil), "the group is back")
	}
}

func TestConntrackPeerCert_RenewalKeepsTheFlow(t *testing.T) {
	cp := cert.NewCAPool()
	before, after := peerCertHost("a", "managed"), peerCertHost("b", "managed")
	fw := peerCertFirewall(t, before)
	p := peerCertPacket()
	require.NoError(t, fw.Drop(p, true, before, cp, nil))
	assert.NoError(t, fw.Drop(p, false, after, cp, nil), "reply out after the renewal")
	assert.NoError(t, fw.Drop(p, true, after, cp, nil), "request in after the renewal")
}

func TestConntrackPeerCert_OutboundFlowIsNotChanged(t *testing.T) {
	// A flow that this host started is checked against the outbound rules, which allow each peer.
	cp := cert.NewCAPool()
	before, after := peerCertHost("a", "managed"), peerCertHost("b", "restricted")
	fw := peerCertFirewall(t, before)
	p := peerCertPacket()
	require.NoError(t, fw.Drop(p, false, before, cp, nil))
	assert.NoError(t, fw.Drop(p, true, after, cp, nil), "reply in")
	assert.NoError(t, fw.Drop(p, false, after, cp, nil), "request out")
}
