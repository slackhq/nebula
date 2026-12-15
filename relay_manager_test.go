package nebula

import (
	"bytes"
	"log/slog"
	"net/netip"
	"sync"
	"testing"

	"github.com/flynn/noise"
	"github.com/gaissmai/bart"
	"github.com/slackhq/nebula/cert"
	"github.com/slackhq/nebula/config"
	"github.com/slackhq/nebula/test"
	"github.com/slackhq/nebula/udp"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// TestStartRelaysLogDedupe verifies that repeated attempts with the same relay set drop the log
// chatter to Debug, mirroring how the normal handshake retry loop quiets down once it's already
// announced its targets.
func TestStartRelaysLogDedupe(t *testing.T) {
	vpnIp := netip.MustParseAddr("100.64.99.4")
	otherRelay := netip.MustParseAddr("100.64.99.5")

	newHH := func() *HandshakeHostInfo {
		// Use the target's own vpnIp as the "relay" so the loop body skips it without
		// touching any sender-side state. That isolates the test to the level-selection
		// behavior of the top-level "Attempt to relay through hosts" log.
		hostinfo := &HostInfo{
			vpnAddrs:     []netip.Addr{vpnIp},
			localIndexId: 1,
			remotes:      NewRemoteList([]netip.Addr{vpnIp}, nil),
		}
		hostinfo.remotes.relays = []netip.Addr{vpnIp}
		return &HandshakeHostInfo{hostinfo: hostinfo}
	}

	// Park any extra relay addresses we'll introduce mid-test in myVpnAddrsTable so the loop
	// body always skips before touching f.Handshake (which would need a real handshakeManager).
	addrTable := new(bart.Lite)
	addrTable.Insert(netip.PrefixFrom(otherRelay, otherRelay.BitLen()))
	f := &Interface{myVpnAddrsTable: addrTable}

	newRM := func(buf *bytes.Buffer) *relayManager {
		l := test.NewLoggerWithOutputAndLevel(buf, slog.LevelDebug)
		rm := &relayManager{l: l, hostmap: newHostMap(l)}
		rm.useRelays.Store(true)
		return rm
	}

	const msg = `msg="Attempt to relay through hosts"`

	t.Run("first attempt logs at Info", func(t *testing.T) {
		var buf bytes.Buffer
		rm := newRM(&buf)
		hh := newHH()
		rm.StartRelays(f, vpnIp, hh.hostinfo, &hh.lastRelays, nil)
		assert.Equal(t, []netip.Addr{vpnIp}, hh.lastRelays, "lastRelays should record the relay set we just attempted")
		assert.Contains(t, buf.String(), "level=INFO "+msg, "expected Info level on first attempt")
	})

	t.Run("repeat attempt with same relays drops to Debug", func(t *testing.T) {
		var buf bytes.Buffer
		rm := newRM(&buf)
		hh := newHH()
		rm.StartRelays(f, vpnIp, hh.hostinfo, &hh.lastRelays, nil)
		first := append([]netip.Addr(nil), hh.lastRelays...)
		buf.Reset()
		rm.StartRelays(f, vpnIp, hh.hostinfo, &hh.lastRelays, nil)
		assert.Equal(t, first, hh.lastRelays)
		assert.Contains(t, buf.String(), "level=DEBUG "+msg, "expected Debug level on identical retry")
		assert.NotContains(t, buf.String(), "level=INFO "+msg, "Info should not fire on identical retry")
	})

	t.Run("changed relay list bumps back to Info", func(t *testing.T) {
		var buf bytes.Buffer
		rm := newRM(&buf)
		hh := newHH()
		rm.StartRelays(f, vpnIp, hh.hostinfo, &hh.lastRelays, nil)
		buf.Reset()

		// The lighthouse handed us a new set this round.
		hh.hostinfo.remotes.relays = []netip.Addr{vpnIp, otherRelay}

		rm.StartRelays(f, vpnIp, hh.hostinfo, &hh.lastRelays, nil)
		assert.Equal(t, []netip.Addr{vpnIp, otherRelay}, hh.lastRelays)
		assert.Contains(t, buf.String(), "level=INFO "+msg, "expected Info when the relay list changes")
	})

	t.Run("disabled relays clears lastRelays and emits no Attempt log", func(t *testing.T) {
		var buf bytes.Buffer
		rm := newRM(&buf)
		rm.useRelays.Store(false)
		hh := newHH()
		hh.lastRelays = []netip.Addr{vpnIp}

		rm.StartRelays(f, vpnIp, hh.hostinfo, &hh.lastRelays, nil)
		assert.Nil(t, hh.lastRelays, "with relays disabled lastRelays should be cleared")
		assert.NotContains(t, buf.String(), msg, "should not log when we shortcut out")
	})
}

// TestHandleCreateRelayRequestRejectsSpoofedFrom verifies that a relay only forwards a CreateRelayRequest
// when relayFrom is the peer that sent it. Otherwise any peer could reset another host's established
// relay back to Requested, or allocate unbounded relay entries on the target's hostinfo.
func TestHandleCreateRelayRequestRejectsSpoofedFrom(t *testing.T) {
	l := test.NewLogger()
	relayAddr := netip.MustParseAddr("10.128.0.128")
	malloryAddr := netip.MustParseAddr("10.128.0.3")
	victimAddr := netip.MustParseAddr("10.128.0.1")
	targetAddr := netip.MustParseAddr("10.128.0.2")

	addrTable := new(bart.Lite)
	addrTable.Insert(netip.PrefixFrom(relayAddr, relayAddr.BitLen()))
	hm := newHostMap(l)
	f := &Interface{myVpnAddrsTable: addrTable, hostMap: hm}
	rm := &relayManager{l: l, hostmap: hm}
	rm.amRelay.Store(true)

	newRelayState := func() RelayState {
		return RelayState{relayForByAddr: map[netip.Addr]*Relay{}, relayForByIdx: map[uint32]*Relay{}}
	}
	mallory := &HostInfo{vpnAddrs: []netip.Addr{malloryAddr}, localIndexId: 1, relayState: newRelayState()}
	target := &HostInfo{
		vpnAddrs:     []netip.Addr{targetAddr},
		localIndexId: 2,
		remotes:      NewRemoteList([]netip.Addr{targetAddr}, nil),
		relayState:   newRelayState(),
	}
	target.SetRemote(netip.MustParseAddrPort("192.0.2.2:4242"))
	hm.unlockedAddHostInfo(mallory, f)
	hm.unlockedAddHostInfo(target, f)

	// The victim already has a working relay to the target through us.
	_, err := AddRelay(l, target, hm, victimAddr, nil, ForwardingType, Established)
	require.NoError(t, err)
	relaysBefore := len(hm.Relays)

	for i := range 10 {
		spoofed := netip.AddrFrom4([4]byte{10, 128, 1, byte(i)})
		for _, from := range []netip.Addr{victimAddr, spoofed} {
			rm.handleCreateRelayRequest(cert.Version2, mallory, f, &NebulaControl{
				Type:                NebulaControl_CreateRelayRequest,
				InitiatorRelayIndex: uint32(100 + i),
				RelayFromAddr:       netAddrToProtoAddr(from),
				RelayToAddr:         netAddrToProtoAddr(targetAddr),
			})
		}
	}

	r, ok := target.relayState.QueryForwardingByIp(victimAddr)
	require.True(t, ok)
	assert.Equal(t, Established, r.State, "victim's relay must not be reset by a request from another peer")
	assert.Len(t, hm.Relays, relaysBefore, "spoofed requests must not allocate relay entries")
	assert.Empty(t, mallory.relayState.CopyAllRelayFor(), "spoofed requests must not create state on the sender")
}

func TestRelayManager_amRelayKeepsUseRelays(t *testing.T) {
	l := test.NewLogger()
	c := config.NewC(l)
	require.NoError(t, c.LoadString("relay:\n  am_relay: true\n  use_relays: true\n"))
	hm := newHostMap(l)
	rm := NewRelayManager(t.Context(), l, hm, c)

	assert.True(t, rm.GetAmRelay())
	assert.True(t, rm.GetUseRelays())

	require.NoError(t, c.ReloadConfigString("relay:\n  am_relay: true\n  use_relays: false\n").Err)
	assert.True(t, rm.GetAmRelay())
	assert.False(t, rm.GetUseRelays())
}

// TestTerminalAndForwardingCoexistSamePeer verifies that a host acting both as
// a relay and as a relay client can hold a Terminal relay and a Forwarding half
// for the same PeerAddr on the same HostInfo without overwriting each other.
func TestTerminalAndForwardingCoexistSamePeer(t *testing.T) {
	l := test.NewLogger()
	hm := newHostMap(l)
	rm := &relayManager{l: l, hostmap: hm}
	rm.amRelay.Store(true)
	rm.useRelays.Store(true)

	self := netip.MustParseAddr("10.128.0.10")
	addrA := netip.MustParseAddr("10.128.0.11")
	addrB := netip.MustParseAddr("10.128.0.12")

	newPeer := func(addr netip.Addr, localIdx uint32, remote string, keyID byte) *HostInfo {
		h := &HostInfo{
			vpnAddrs:     []netip.Addr{addr},
			localIndexId: localIdx,
			remotes:      NewRemoteList([]netip.Addr{addr}, nil),
			ConnectionState: &ConnectionState{
				eKey:   relayBatchKey(noise.CipherChaChaPoly, keyID),
				dKey:   relayBatchKey(noise.CipherChaChaPoly, keyID),
				window: NewBits(ReplayWindow),
			},
			relayState: RelayState{
				relayForByAddr: map[netip.Addr]*Relay{},
				relayForByIdx:  map[uint32]*Relay{},
			},
		}
		h.SetRemote(netip.MustParseAddrPort(remote))
		hm.Hosts[addr] = h
		hm.Indexes[localIdx] = h
		return h
	}

	a := newPeer(addrA, 101, "192.0.2.11:4242", 1)
	b := newPeer(addrB, 102, "192.0.2.12:4242", 2)

	tbl := new(bart.Lite)
	tbl.Insert(netip.PrefixFrom(self, self.BitLen()))
	f := &Interface{
		l:               l,
		hostMap:         hm,
		myVpnAddrsTable: tbl,
		myVpnAddrs:      []netip.Addr{self},
		relayManager:    rm,
		writers:         []udp.Conn{&relayBatchConn{}},
		messageMetrics:  newMessageMetrics(),
	}
	f.connectionManager = &connectionManager{intf: f, relayUsed: map[uint32]struct{}{}, relayUsedLock: &sync.RWMutex{}}

	// 1. Self holds an Established Terminal relay to B via A (peerAddr=B on HostInfo A).
	termIdx, err := AddRelay(l, a, hm, addrB, new(uint32), TerminalType, Established)
	require.NoError(t, err)

	// 2. A asks Self to forward traffic A -> B (Forwarding halves on A under B and on B under A).
	reqFwd := &NebulaControl{
		Type:                NebulaControl_CreateRelayRequest,
		InitiatorRelayIndex: 7001,
		RelayFromAddr:       netAddrToProtoAddr(addrA),
		RelayToAddr:         netAddrToProtoAddr(addrB),
	}
	rm.handleCreateRelayRequest(cert.Version2, a, f, reqFwd)

	term, ok := a.relayState.QueryRelayForByIp(addrB)
	require.True(t, ok, "terminal relay to B via A must survive forwarding request A -> B")
	assert.Equal(t, termIdx, term.LocalIndex)
	assert.Equal(t, TerminalType, term.Type)

	fwdA, ok := a.relayState.QueryForwardingByIp(addrB)
	require.True(t, ok, "forwarding half on A for B must be installed")
	assert.Equal(t, ForwardingType, fwdA.Type)
	assert.NotEqual(t, termIdx, fwdA.LocalIndex)

	fwdB, ok := b.relayState.QueryForwardingByIp(addrA)
	require.True(t, ok, "forwarding half on B for A must be installed")
	assert.Equal(t, ForwardingType, fwdB.Type)

	// 3. B forwards a Terminal request for A -> Self (target == self, arrived via B):
	//    Terminal entry on B under A must not overwrite the Forwarding half on B under A.
	reqTerm := &NebulaControl{
		Type:                NebulaControl_CreateRelayRequest,
		InitiatorRelayIndex: 8002,
		RelayFromAddr:       netAddrToProtoAddr(addrA),
		RelayToAddr:         netAddrToProtoAddr(self),
	}
	rm.handleCreateRelayRequest(cert.Version2, b, f, reqTerm)

	termB, ok := b.relayState.QueryRelayForByIp(addrA)
	require.True(t, ok, "terminal relay from A via B must be installed")
	assert.Equal(t, TerminalType, termB.Type)
	assert.Equal(t, Established, termB.State)

	fwdBAfter, ok := b.relayState.QueryForwardingByIp(addrA)
	require.True(t, ok, "forwarding half on B for A must survive terminal request A -> Self via B")
	assert.Equal(t, fwdB.LocalIndex, fwdBAfter.LocalIndex)
}
