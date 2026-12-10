//go:build !fips140v1.0

package nebula

import (
	"bytes"
	"context"
	"io"
	"log/slog"
	"net/netip"
	"testing"
	"time"

	"github.com/flynn/noise"
	"github.com/rcrowley/go-metrics"
	"github.com/slackhq/nebula/cert"
	"github.com/slackhq/nebula/cert_test"
	"github.com/slackhq/nebula/config"
	"github.com/slackhq/nebula/handshake/fragment"
	"github.com/slackhq/nebula/header"
	"github.com/slackhq/nebula/noiseutil"
	"github.com/slackhq/nebula/udp"
)

type fuzzHybridEnv struct {
	ca      cert.Certificate
	pool    *cert.CAPool
	respCS  *CertState
	initCS  *CertState
	rogueCS *CertState
}

func newFuzzHybridEnv(tb testing.TB) fuzzHybridEnv {
	tb.Helper()
	ca, _, caKey, _ := cert_test.NewTestCaCert(
		cert.Version2, cert.Curve_Ed25519_MLKEM768_MLDSA65,
		time.Now().Add(-time.Hour), time.Now().Add(time.Hour),
		nil, nil, nil,
	)
	mk := func(name, network string) *CertState {
		c, _, keyPEM, _ := cert_test.NewTestCert(
			cert.Version2, cert.Curve_Ed25519_MLKEM768_MLDSA65,
			ca, caKey, name,
			ca.NotBefore(), ca.NotAfter(),
			[]netip.Prefix{netip.MustParsePrefix(network)},
			nil, nil,
		)
		key, _, curve, err := cert.UnmarshalPrivateKeyFromPEM(keyPEM)
		if err != nil {
			tb.Fatalf("UnmarshalPrivateKeyFromPEM: %v", err)
		}
		cs, err := newCertState(cert.Version2, nil, c, false, curve, key, "aes")
		if err != nil {
			tb.Fatalf("newCertState: %v", err)
		}
		return cs
	}
	pool := cert.NewCAPool()
	if err := pool.AddCA(ca); err != nil {
		tb.Fatalf("AddCA: %v", err)
	}
	return fuzzHybridEnv{
		ca:      ca,
		pool:    pool,
		respCS:  mk("responder", "10.0.0.1/24"),
		initCS:  mk("initiator", "10.0.0.2/24"),
		rogueCS: mk("rogue", "10.0.0.99/24"),
	}
}

func newFuzzRelayVia(hm *HandshakeManager, peerAddr netip.Addr) ViaSender {
	var k [32]byte
	cs := noise.NewCipherSuite(noise.DH25519, noise.CipherAESGCM, noise.HashSHA256)
	c := noiseutil.NewCipherState(noise.UnsafeNewCipherState(cs, k, 1), noiseutil.CipherAESGCM)
	relayVpn := netip.MustParseAddr("10.0.0.254")
	relayAddr := netip.MustParseAddrPort("198.51.100.254:4242")
	relayHI := &HostInfo{
		localIndexId:  7001,
		remoteIndexId: 7002,
		vpnAddrs:      []netip.Addr{relayVpn},
		remotes:       NewRemoteList([]netip.Addr{relayVpn}, nil),
		relayState: RelayState{
			relayForByAddr: map[netip.Addr]*Relay{},
			relayForByIdx:  map[uint32]*Relay{},
		},
		ConnectionState: &ConnectionState{
			eKey:   c,
			dKey:   c,
			window: NewBits(16),
		},
	}
	relayHI.remote.Store(&relayAddr)
	relay := &Relay{
		LocalIndex:  55,
		RemoteIndex: 66,
		PeerAddr:    peerAddr,
		Type:        ForwardingType,
		State:       Established,
	}
	relayHI.relayState.InsertRelay(peerAddr, relay.LocalIndex, relay)
	return ViaSender{
		UdpAddr:   relayAddr,
		IsRelayed: true,
		relayHI:   relayHI,
		relay:     relay,
	}
}

func newFuzzHybridManager(tb testing.TB, pool *cert.CAPool, cs *CertState, fragMode fragmentMode) (*HandshakeManager, *fragRecordingConn) {
	tb.Helper()
	l := slog.New(slog.NewTextHandler(io.Discard, nil))
	conn := &fragRecordingConn{}
	cfg := defaultHandshakeConfig
	// Keep repairDelay 0 so fuzz iterations never spawn background AfterFunc timers.
	cfg.fragment = fragmentConfig{mode: fragMode}
	lh := newTestLighthouse()
	lh.remoteAllowList.Store(&RemoteAllowList{})
	hostMap := newHostMap(l)
	hostMap.preferredRanges.Store(&[]netip.Prefix{})
	hm := NewHandshakeManager(l, hostMap, lh, conn, cfg)

	p := &PKI{}
	p.cs.Store(cs)
	p.caPool.Store(pool)

	hm.f = &Interface{
		ctx:                 context.Background(),
		handshakeManager:    hm,
		outside:             conn,
		messageMetrics:      newMessageMetricsOnlyRecvError(),
		metricHandshakes:    metrics.NilHistogram{},
		cachedPacketMetrics: &cachedPacketMetrics{sent: metrics.NilCounter{}, dropped: metrics.NilCounter{}},
		pki:                 p,
		l:                   l,
		lightHouse:          lh,
		hostMap:             hostMap,
		myVpnAddrsTable:     cs.myVpnAddrsTable,
		myVpnNetworksTable:  cs.myVpnNetworksTable,
		writers:             []udp.Conn{conn},
	}
	hm.f.tryPromoteEvery.Store(defaultPromoteEvery)
	hm.f.reQueryEvery.Store(defaultReQueryEvery)

	conf := config.NewC(l)
	hm.f.relayManager = NewRelayManager(context.Background(), l, hostMap, conf)
	cm, err := newConnectionManagerFromConfig(l, conf, hostMap, NewPunchyFromConfig(l, conf, nil))
	if err != nil {
		tb.Fatalf("newConnectionManagerFromConfig: %v", err)
	}
	hm.f.connectionManager = cm
	hm.f.connectionManager.intf = hm.f

	return hm, conn
}

func fuzzDeliver(hm *HandshakeManager, via ViaSender, pkt []byte) {
	var h header.H
	if err := h.Parse(pkt); err != nil {
		return
	}
	if h.Type != header.Handshake {
		return
	}
	// Clone so HandleIncoming / reassemble cannot alias caller slices.
	hm.HandleIncoming(via, append([]byte(nil), pkt...), &h)
}

func fuzzMutateWire(pkt, spec []byte) []byte {
	if len(pkt) == 0 || len(spec) == 0 {
		return pkt
	}
	switch spec[0] % 4 {
	case 0:
		// Flip a byte at a chosen offset.
		out := append([]byte(nil), pkt...)
		off := int(spec[0]) % len(out)
		if len(spec) >= 2 {
			off = int(spec[1]) % len(out)
		}
		mask := byte(0x01)
		if len(spec) >= 3 && spec[2] != 0 {
			mask = spec[2]
		}
		out[off] ^= mask
		return out
	case 1:
		// Truncate.
		n := len(pkt) / 2
		if len(spec) >= 2 {
			n = int(spec[1]) % (len(pkt) + 1)
		}
		return append([]byte(nil), pkt[:n]...)
	case 2:
		// Append trailing garbage.
		out := make([]byte, 0, len(pkt)+len(spec))
		out = append(out, pkt...)
		return append(out, spec...)
	default:
		return append([]byte(nil), pkt...)
	}
}

func assertTunnelsMatch(t *testing.T, initHI, respHI *HostInfo) {
	t.Helper()
	if initHI.ConnectionState == nil || respHI.ConnectionState == nil {
		t.Fatalf("installed tunnel has nil ConnectionState")
	}
	if initHI.remoteIndexId != respHI.localIndexId || respHI.remoteIndexId != initHI.localIndexId {
		t.Fatalf("index mismatch: init=(local=%d remote=%d) resp=(local=%d remote=%d)",
			initHI.localIndexId, initHI.remoteIndexId, respHI.localIndexId, respHI.remoteIndexId)
	}
	nb := make([]byte, 12)
	for _, pair := range [][2]*ConnectionState{
		{initHI.ConnectionState, respHI.ConnectionState},
		{respHI.ConnectionState, initHI.ConnectionState},
	} {
		ct, err := pair[0].eKey.EncryptDanger(nil, nil, []byte("tunnel-check"), 10, nb)
		if err != nil {
			t.Fatalf("EncryptDanger: %v", err)
		}
		pt, err := pair[1].dKey.DecryptDanger(nil, nil, ct, 10, nb)
		if err != nil {
			t.Fatalf("DecryptDanger: %v", err)
		}
		if !bytes.Equal(pt, []byte("tunnel-check")) {
			t.Fatalf("decrypted mismatch: got %q", pt)
		}
	}
}

// FuzzHybridHandshakeNetwork drives an initiator and responder HandshakeManager
// through the 4-message HandshakeIX1MLKEM exchange over an adversarial network
// that drops, duplicates, reorders, corrupts, truncates, injects packets, and
// triggers retries. Both unfragmented and fragmented transports are exercised.
func FuzzHybridHandshakeNetwork(f *testing.F) {
	env := newFuzzHybridEnv(f)

	// Clean delivery, loss, duplication, reordering, corruption, and retries.
	f.Add(uint8(0), []byte{0, 0, 0, 0, 0, 0, 0, 0}, []byte{})
	f.Add(uint8(1), []byte{0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0}, []byte{})
	f.Add(uint8(2), []byte{0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0}, []byte{})
	f.Add(uint8(1), []byte{1, 0, 2, 0, 5, 0, 3, 0, 4, 0, 0, 0}, []byte{0, 20, 0x01})
	f.Add(uint8(4), []byte{8, 0, 9, 0, 10, 0, 0, 0, 0, 0}, []byte{1, 12})
	f.Add(uint8(5), []byte{2, 3, 4, 5, 6, 7, 8, 9, 10, 0}, []byte{0x10, 0x02, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 3})
	// Cookie pressure mode (flags&8 != 0) with fragmentAuto (flags%3 == 1 -> 10).
	f.Add(uint8(10), []byte{0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0}, []byte{})
	f.Add(uint8(10), []byte{0, 4, 0, 7, 0, 9, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0}, []byte{0, 16, 0xff})

	f.Fuzz(func(t *testing.T, flags uint8, ops []byte, inject []byte) {
		var fragMode fragmentMode
		switch flags % 3 {
		case 0:
			fragMode = fragmentNever
		case 1:
			fragMode = fragmentAuto
		default:
			fragMode = fragmentAlways
		}

		respHM, respConn := newFuzzHybridManager(t, env.pool, env.respCS, fragMode)
		defer respHM.stopFragmentTransport()
		if flags&8 != 0 {
			// Put the responder's fragment table under load so unvalidated fragmented msg1
			// packets trigger sendCookie -> handleCookie -> cookies.valid round-trips.
			respHM.hybrid.fragTable = fragment.NewTable[fragKey, fragSource](fragment.TableConfig{
				MaxBytes:     64 * 1024,
				MaxEntries:   2,
				MaxPerSource: 1,
				TTL:          10 * time.Second,
			})
			dummyHdr := fragment.Header{FragID: 0xdeadbeef, MsgLen: 2000, Index: 0}
			if l, err := dummyHdr.Layout(); err == nil {
				_, _ = respHM.hybrid.fragTable.Add(
					fragKey{addr: netip.MustParseAddrPort("198.51.100.200:4242"), fragID: dummyHdr.FragID},
					fragSource{addr: netip.MustParseAddrPort("198.51.100.200:4242")},
					time.Now(), dummyHdr, make([]byte, l.SymbolSize),
				)
			}
		}
		initHM, initConn := newFuzzHybridManager(t, env.pool, env.initCS, fragMode)
		defer initHM.stopFragmentTransport()
		rogueHM, rogueConn := newFuzzHybridManager(t, env.pool, env.rogueCS, fragMode)
		defer rogueHM.stopFragmentTransport()

		respVpn := netip.MustParseAddr("10.0.0.1")
		initVpn := netip.MustParseAddr("10.0.0.2")
		relayVpn := netip.MustParseAddr("10.0.0.254")
		initVia := ViaSender{UdpAddr: netip.MustParseAddrPort("198.51.100.1:4242")}
		respVia := ViaSender{UdpAddr: netip.MustParseAddrPort("198.51.100.2:4242")}
		altVia := ViaSender{UdpAddr: netip.MustParseAddrPort("198.51.100.99:4242")}
		rogueVia := ViaSender{UdpAddr: netip.MustParseAddrPort("198.51.100.88:4242")}
		now := time.Now()

		// Teach the initiator's lighthouse where the responder lives.
		rl := NewRemoteList([]netip.Addr{respVpn}, nil)
		rl.addrs = []netip.AddrPort{respVia.UdpAddr}
		initHM.lightHouse.addrMap[respVpn] = rl

		// Optionally pre-populate an existing tunnel in mainHostMap to verify
		// that failed/forged/incomplete handshakes never clobber it.
		var existingTunnel *HostInfo
		if flags&4 != 0 {
			existingTunnel = &HostInfo{
				localIndexId:  999999,
				remoteIndexId: 888888,
				vpnAddrs:      []netip.Addr{respVpn},
				ConnectionState: &ConnectionState{
					window: NewBits(16),
				},
			}
			initHM.mainHostMap.unlockedAddHostInfo(existingTunnel, initHM.f)
		}

		flushed := 0
		initHM.StartHandshake(respVpn, func(hh *HandshakeHostInfo) {
			hh.packetStore = append(hh.packetStore, &cachedPacket{
				messageType: header.Message,
				packet:      []byte("queued-app-data"),
				callback: func(_ header.MessageType, _ header.MessageSubType, _ *HostInfo, _, _, _ []byte) {
					flushed++
				},
			})
		})
		hh := initHM.hybrid.queryOutboundByVpn(respVpn)
		if hh == nil {
			t.Fatal("StartHandshake did not create pending entry")
		}
		initHM.hybrid.handleOutbound(outboundRetry{vpnAddr: respVpn, attempt: hh.attempt}, false)

		type queuedPkt struct {
			toResp bool
			via    ViaSender
			data   []byte
		}
		var queue []queuedPkt
		drain := func() {
			for _, p := range initConn.take() {
				queue = append(queue, queuedPkt{toResp: true, via: initVia, data: p})
			}
			for _, p := range respConn.take() {
				queue = append(queue, queuedPkt{toResp: false, via: respVia, data: p})
			}
			for _, p := range rogueConn.take() {
				queue = append(queue, queuedPkt{toResp: false, via: rogueVia, data: p})
			}
			// Cap queue size to keep fuzz iterations bounded.
			if len(queue) > 64 {
				queue = queue[len(queue)-64:]
			}
		}
		drain()

		const maxSteps = 48
		for step := 0; step < len(ops) && step < maxSteps; step++ {
			op := ops[step]
			switch op % 11 {
			case 0:
				// Deliver next queued packet cleanly.
				if len(queue) == 0 {
					break
				}
				p := queue[0]
				queue = queue[1:]
				if p.toResp {
					fuzzDeliver(respHM, p.via, p.data)
				} else {
					fuzzDeliver(initHM, p.via, p.data)
				}
			case 1:
				// Drop next queued packet.
				if len(queue) > 0 {
					queue = queue[1:]
				}
			case 2:
				// Duplicate next queued packet (deliver without popping).
				if len(queue) == 0 {
					break
				}
				p := queue[0]
				if p.toResp {
					fuzzDeliver(respHM, p.via, p.data)
				} else {
					fuzzDeliver(initHM, p.via, p.data)
				}
			case 3:
				// Reorder: deliver from the tail of the queue.
				if len(queue) == 0 {
					break
				}
				last := len(queue) - 1
				p := queue[last]
				queue = queue[:last]
				if p.toResp {
					fuzzDeliver(respHM, p.via, p.data)
				} else {
					fuzzDeliver(initHM, p.via, p.data)
				}
			case 4:
				// Corrupt/truncate a copy of the next queued packet and deliver it.
				if len(queue) == 0 {
					break
				}
				p := queue[0]
				bad := fuzzMutateWire(p.data, inject)
				if p.toResp {
					fuzzDeliver(respHM, p.via, bad)
				} else {
					fuzzDeliver(initHM, p.via, bad)
				}
			case 5:
				// Trigger an initiator outbound retry on whatever handshake is currently pending.
				if cur := initHM.hybrid.queryOutboundByVpn(respVpn); cur != nil {
					initHM.hybrid.handleOutbound(outboundRetry{vpnAddr: respVpn, attempt: cur.attempt}, op&0x10 != 0)
				}
			case 6:
				// Inject fuzz-crafted bytes to responder or initiator, optionally from an alternate path.
				if len(inject) == 0 {
					break
				}
				via := initVia
				if op&0x20 != 0 {
					via = altVia
				}
				if op&0x40 != 0 {
					fuzzDeliver(respHM, via, inject)
				} else {
					fuzzDeliver(initHM, respVia, inject)
				}
			case 7:
				// Deliver next queued packet from an alternate source address.
				if len(queue) == 0 {
					break
				}
				p := queue[0]
				queue = queue[1:]
				if p.toResp {
					fuzzDeliver(respHM, altVia, p.data)
				} else {
					fuzzDeliver(initHM, altVia, p.data)
				}
			case 8:
				// Route an initiator packet to a rogue responder (wrong VPN IP, valid CA)
				// to exercise checkInitiatorPeerCert on msg2.
				if len(queue) == 0 {
					break
				}
				p := queue[0]
				if p.toResp {
					fuzzDeliver(rogueHM, initVia, p.data)
				}
			case 9:
				// Advance simulated clock and run fragment/cookie/pending-responder maintenance ticks.
				now = now.Add(time.Duration(1+int(op>>4)*5) * time.Second)
				respHM.hybrid.tickFragmentTransport(now)
				respHM.hybrid.expirePendingResponders(now)
				initHM.hybrid.tickFragmentTransport(now)
			case 10:
				// Trigger relayEstablished on the initiator so msg1 is sent via a relay callback.
				initHM.relayEstablished(respVpn, relayVpn, func(p []byte) error {
					queue = append(queue, queuedPkt{toResp: true, via: initVia, data: append([]byte(nil), p...)})
					return nil
				})
			}
			drain()

			// Invariant: initiator must never flush queued packets before installing the new tunnel.
			initHI := initHM.mainHostMap.QueryVpnAddr(respVpn)
			if flushed > 0 && (initHI == nil || initHI == existingTunnel) {
				t.Fatalf("queued packets flushed before initiator installed new tunnel")
			}
			// Invariant: if a pre-existing tunnel was present and the handshake has not
			// completed (no flushed packets), the existing tunnel must still be intact.
			if existingTunnel != nil && flushed == 0 && initHI != existingTunnel {
				t.Fatalf("pre-existing tunnel clobbered before new handshake completed")
			}
		}

		// Final consistency checks.
		initHI := initHM.mainHostMap.QueryVpnAddr(respVpn)
		respHI := respHM.mainHostMap.QueryVpnAddr(initVpn)
		if initHI != nil && initHI.ConnectionState == nil {
			t.Fatal("initiator installed tunnel with nil ConnectionState")
		}
		if respHI != nil && respHI.ConnectionState == nil {
			t.Fatal("responder installed tunnel with nil ConnectionState")
		}
		if initHI != nil && initHI != existingTunnel && respHI != nil {
			assertTunnelsMatch(t, initHI, respHI)
		}
	})
}

// FuzzHybridResponderPackets feeds arbitrary raw bytes directly into a
// responder HandshakeManager's handleMessage path in three states: fresh
// (awaiting msg1), pending (awaiting msg3), and completed (exercising
// answerRepeat, answerRepeatMsg3, and answerRepeatContinuation).
func FuzzHybridResponderPackets(f *testing.F) {
	env := newFuzzHybridEnv(f)

	// Capture real unfragmented and fragmented msg1/msg3 packets as seeds.
	f.Add(uint8(0), []byte{})
	f.Add(uint8(1), make([]byte, header.Len+16))
	f.Add(uint8(2), make([]byte, header.Len+32))
	for _, st := range []header.MessageSubType{
		header.HandshakeIX1MLKEM,
		header.HandshakeIX1MLKEMFragmented,
		header.HandshakeIXPSK0,
	} {
		for _, ctr := range []uint64{1, 2, 3, 4} {
			pkt := header.Encode(make([]byte, header.Len+32), header.Version, header.Handshake, st, 1000, ctr)
			f.Add(uint8(0), pkt)
			f.Add(uint8(1), pkt)
			f.Add(uint8(2), pkt)
		}
	}

	f.Fuzz(func(t *testing.T, state uint8, raw []byte) {
		var fragMode fragmentMode
		switch (state >> 6) % 3 {
		case 0:
			fragMode = fragmentNever
		case 1:
			fragMode = fragmentAuto
		default:
			fragMode = fragmentAlways
		}
		respHM, respConn := newFuzzHybridManager(t, env.pool, env.respCS, fragMode)
		defer respHM.stopFragmentTransport()

		via := ViaSender{UdpAddr: netip.MustParseAddrPort("198.51.100.10:4242")}
		if state&0x20 != 0 {
			via = newFuzzRelayVia(respHM, netip.MustParseAddr("10.0.0.2"))
		}

		// Advance responder to pending (state%3 == 1) or completed (state%3 == 2)
		// using a real initiator HandshakeManager so target indexes exist.
		var respIndex uint32
		if state%3 > 0 {
			initHM, initConn := newFuzzHybridManager(t, env.pool, env.initCS, fragmentNever)
			defer initHM.stopFragmentTransport()
			respVpn := netip.MustParseAddr("10.0.0.1")
			rl := NewRemoteList([]netip.Addr{respVpn}, nil)
			rl.addrs = []netip.AddrPort{netip.MustParseAddrPort("198.51.100.20:4242")}
			initHM.lightHouse.addrMap[respVpn] = rl
			initHM.StartHandshake(respVpn, nil)
			hh := initHM.hybrid.queryOutboundByVpn(respVpn)
			initHM.hybrid.handleOutbound(outboundRetry{vpnAddr: respVpn, attempt: hh.attempt}, false)
			for _, p := range initConn.take() {
				fuzzDeliver(respHM, via, p)
			}
			msg2Pkts := respConn.take()
			for _, p := range msg2Pkts {
				var h header.H
				if err := h.Parse(p); err == nil {
					if pr := respHM.hybrid.queryResponderByIndex(h.RemoteIndex); pr != nil {
						respIndex = pr.localIndex
					}
				}
				fuzzDeliver(initHM, ViaSender{UdpAddr: netip.MustParseAddrPort("198.51.100.20:4242")}, p)
			}
			if state%3 == 2 {
				for _, p := range initConn.take() {
					fuzzDeliver(respHM, via, p)
				}
				respConn.take()
				if hi := respHM.mainHostMap.QueryVpnAddr(netip.MustParseAddr("10.0.0.2")); hi != nil {
					respIndex = hi.localIndexId
				}
			} else {
				respHM.hybrid.RLock()
				for idx := range respHM.hybrid.respondersByIndex {
					respIndex = idx
					break
				}
				respHM.hybrid.RUnlock()
			}
		}

		// Deliver raw packet as-is, and also split raw into up to 4 length-prefixed
		// sub-packets so multi-fragment sequences (e.g. interleaved stage 0 and stage 3
		// fragments sharing a FragID in fragTable) are exercised.
		deliverTargeted := func(pkt []byte) {
			fuzzDeliver(respHM, via, pkt)
			if respIndex != 0 && len(pkt) >= header.Len {
				targeted := append([]byte(nil), pkt...)
				var h header.H
				if err := h.Parse(targeted); err == nil && h.Type == header.Handshake {
					header.Encode(targeted, h.Version, h.Type, h.Subtype, respIndex, h.MessageCounter)
					fuzzDeliver(respHM, via, targeted)
				}
			}
		}
		deliverTargeted(raw)
		rest := raw
		for i := 0; i < 4 && len(rest) >= 2; i++ {
			n := int(rest[0])<<8 | int(rest[1])
			rest = rest[2:]
			if n == 0 || n > len(rest) {
				break
			}
			deliverTargeted(rest[:n])
			rest = rest[n:]
		}
	})
}
