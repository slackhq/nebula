package nebula

// A firewall reload that removes the rule of a flow must stop the flow in both directions. Deleting the conntrack
// entry that fails the new rules is not enough: a packet in the other direction would then create a new entry from
// the rules of its own direction (for example the outbound rule "any"), and the flow would continue.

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

type deniedEnv struct {
	t  *testing.T
	h  HostInfo
	cp *cert.CAPool
	fw *Firewall
}

func newDeniedEnv(t *testing.T, timeout time.Duration, inProto uint8) *deniedEnv {
	tbl := new(bart.Lite)
	tbl.Insert(netip.MustParsePrefix("1.1.1.1/8"))
	network := netip.MustParsePrefix("1.2.3.4/24")
	c := cert.CachedCertificate{
		Certificate: &dummyCert{name: "host1", networks: []netip.Prefix{network}, groups: []string{"g"},
			issuer: "signer-shasum"},
		InvertedGroups: map[string]struct{}{"g": {}},
	}
	e := &deniedEnv{t: t, cp: cert.NewCAPool()}
	e.h = HostInfo{ConnectionState: &ConnectionState{peerCert: &c}, vpnAddrs: []netip.Addr{network.Addr()}}
	e.h.buildNetworks(tbl, c.Certificate)
	e.fw = e.rules(timeout, inProto, true)
	return e
}

// rules makes a firewall with the outbound rule "any" and, if inbound, an inbound rule for inProto.
func (e *deniedEnv) rules(timeout time.Duration, inProto uint8, inbound bool) *Firewall {
	fw := NewFirewall(test.NewLoggerWithOutput(&bytes.Buffer{}), timeout, timeout, timeout,
		e.h.ConnectionState.peerCert.Certificate)
	require.NoError(e.t, fw.AddRule(false, firewall.ProtoAny, 0, 0, []string{"any"}, "", "", "", "", ""))
	if inbound {
		require.NoError(e.t, fw.AddRule(true, inProto, 0, 0, []string{"any"}, "", "", "", "", ""))
	}
	return fw
}

// reload installs fw as interface.go reloadFirewall does: the same conntrack, the next rules version.
func (e *deniedEnv) reload(fw *Firewall) {
	fw.Conntrack = e.fw.Conntrack
	fw.rulesVersion = e.fw.rulesVersion + 1
	e.fw = fw
}

func (e *deniedEnv) drop(p firewall.Packet, incoming bool) error {
	return e.fw.Drop(p, incoming, &e.h, e.cp, nil)
}

func deniedPacket(proto uint8) firewall.Packet {
	p := firewall.Packet{LocalAddr: netip.MustParseAddr("1.2.3.4"), RemoteAddr: netip.MustParseAddr("1.2.3.4"),
		Protocol: proto, RemotePort: 40000, LocalPort: 22}
	if proto == iputil.IPProtocolICMP {
		p.RemotePort, p.LocalPort = 77, 0 // the identifier, as parseV4 sets it
	}
	return p
}

func TestConntrackDenied_ReplyFirstAfterReload(t *testing.T) {
	for _, proto := range []uint8{iputil.IPProtocolICMP, iputil.IPProtocolTCP, iputil.IPProtocolUDP} {
		e := newDeniedEnv(t, time.Minute, proto)
		p := deniedPacket(proto)
		require.NoError(t, e.drop(p, true), "request in")
		require.NoError(t, e.drop(p, false), "reply out")

		e.reload(e.rules(time.Minute, proto, false))
		// The reply of a request that the old rules let in is the first packet after the reload.
		assert.ErrorIs(t, e.drop(p, false), ErrNoMatchingRule, "proto %d: reply out after reload", proto)
		assert.ErrorIs(t, e.drop(p, true), ErrNoMatchingRule, "proto %d: request in after reload", proto)
		assert.ErrorIs(t, e.drop(p, false), ErrNoMatchingRule, "proto %d: reply out again", proto)
	}
}

func TestConntrackDenied_RemovedOutboundRule(t *testing.T) {
	// The other direction: this host started the flow, the reload removes the outbound rule, and the inbound rules
	// allow the packets of the peer (here: ICMP from any host).
	l := test.NewLoggerWithOutput(&bytes.Buffer{})
	e := newDeniedEnv(t, time.Minute, iputil.IPProtocolICMP)
	p := deniedPacket(iputil.IPProtocolICMP)
	require.NoError(t, e.drop(p, false), "request out")
	require.NoError(t, e.drop(p, true), "reply in")

	fw := NewFirewall(l, time.Minute, time.Minute, time.Minute, e.h.ConnectionState.peerCert.Certificate)
	require.NoError(t, fw.AddRule(true, iputil.IPProtocolICMP, 0, 0, []string{"any"}, "", "", "", "", ""))
	e.reload(fw) // no outbound rule
	assert.ErrorIs(t, e.drop(p, true), ErrNoMatchingRule, "reply in after reload")
	assert.ErrorIs(t, e.drop(p, false), ErrNoMatchingRule, "request out after reload")
}

func TestConntrackDenied_RequestFirstAfterReload(t *testing.T) {
	e := newDeniedEnv(t, time.Minute, iputil.IPProtocolICMP)
	p := deniedPacket(iputil.IPProtocolICMP)
	require.NoError(t, e.drop(p, true))
	require.NoError(t, e.drop(p, false))

	e.reload(e.rules(time.Minute, iputil.IPProtocolICMP, false))
	assert.ErrorIs(t, e.drop(p, true), ErrNoMatchingRule, "request in after reload")
	assert.ErrorIs(t, e.drop(p, false), ErrNoMatchingRule, "reply out after reload")
}

func TestConntrackDenied_RestoredRuleAllowsTheFlowAgain(t *testing.T) {
	e := newDeniedEnv(t, time.Minute, iputil.IPProtocolICMP)
	p := deniedPacket(iputil.IPProtocolICMP)
	require.NoError(t, e.drop(p, true))
	e.reload(e.rules(time.Minute, iputil.IPProtocolICMP, false))
	require.ErrorIs(t, e.drop(p, false), ErrNoMatchingRule)

	e.reload(e.rules(time.Minute, iputil.IPProtocolICMP, true))
	assert.NoError(t, e.drop(p, false), "reply out after the rule is back")
	assert.NoError(t, e.drop(p, true), "request in after the rule is back")
}

func TestConntrackDenied_OutboundFlowIsNotChanged(t *testing.T) {
	// A flow that this host started is checked against the outbound rules, which still allow it.
	e := newDeniedEnv(t, time.Minute, iputil.IPProtocolICMP)
	p := deniedPacket(iputil.IPProtocolICMP)
	require.NoError(t, e.drop(p, false), "request out")
	require.NoError(t, e.drop(p, true), "reply in")
	e.reload(e.rules(time.Minute, iputil.IPProtocolICMP, false))
	assert.NoError(t, e.drop(p, true), "reply in after reload")
	assert.NoError(t, e.drop(p, false), "request out after reload")
}

func TestConntrackDenied_EntryExpires(t *testing.T) {
	// After the flow stops, the denied entry expires, and the rules decide about a new packet of that tuple.
	e := newDeniedEnv(t, time.Second, iputil.IPProtocolICMP)
	p := deniedPacket(iputil.IPProtocolICMP)
	require.NoError(t, e.drop(p, true))
	e.reload(e.rules(time.Second, iputil.IPProtocolICMP, false))
	require.ErrorIs(t, e.drop(p, false), ErrNoMatchingRule)

	time.Sleep(2500 * time.Millisecond)
	q := deniedPacket(iputil.IPProtocolICMP)
	q.RemotePort = 78
	// A new entry advances the timer wheel of the conntrack; each later check purges one expired entry.
	require.NoError(t, e.drop(q, false))
	require.NoError(t, e.drop(q, false))
	e.fw.Conntrack.Lock()
	_, has := e.fw.Conntrack.Conns[p]
	e.fw.Conntrack.Unlock()
	assert.False(t, has, "the denied entry expired")
	assert.NoError(t, e.drop(p, false), "a new outbound packet of the tuple is allowed by the rules")
}
