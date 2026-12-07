package nebula

import (
	"net/netip"
	"sync"
	"testing"
	"time"

	"github.com/slackhq/nebula/cert"
	"github.com/slackhq/nebula/cert_test"
	"github.com/slackhq/nebula/handshake"
	"github.com/slackhq/nebula/header"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// outboundTestHandshake returns an initiator's handshake with target whose outbound message is a later one, bound to
// a path that records what it is given.
func outboundTestHandshake(t *testing.T, hm *HandshakeManager, target netip.Addr) (*HandshakeHostInfo, *[][]byte) {
	t.Helper()
	msg := make([]byte, header.Len, header.Len+100)
	header.Encode(msg, header.Version, header.Handshake, header.HandshakeIXPSK0, 7, 3)
	msg = append(msg, make([]byte, 100)...)

	var sent [][]byte
	hh := &HandshakeHostInfo{
		attempt: 1,
		counter: 1,
		machine: testMachine(t, true),
		hostinfo: &HostInfo{
			vpnAddrs:     []netip.Addr{target},
			localIndexId: 99,
			remotes:      hm.lightHouse.QueryCache([]netip.Addr{target}),
		},
		outbound: &outboundMessage{msg: msg, sendOnReturnPath: func(p []byte) error {
			sent = append(sent, p)
			return nil
		}},
	}
	hm.indexes[99] = hh
	return hh, &sent
}

// A message an initiator wrote after its first is what its retries send, by the one path it is bound to, for as many
// tries as a first message gets.
func TestRetrySendsOutboundMessage(t *testing.T) {
	hm, conn := newFragTestManager(t)
	target := netip.MustParseAddr("10.0.0.2")
	hh, sent := outboundTestHandshake(t, hm, target)
	hm.vpnIps[target] = hh
	retry := outboundRetry{vpnAddr: target, attempt: 1}

	hm.handleOutbound(retry, false)
	require.Len(t, *sent, 1)
	assert.Equal(t, hh.outbound.msg, (*sent)[0])
	assert.Empty(t, conn.take(), "it goes nowhere else")
	assert.Equal(t, int64(2), hh.counter)
	assert.Equal(t, 1, testCountTimerWheelEntries(hm.OutboundHandshakeTimer), "and is tried again later")

	// New addresses from a lighthouse are no use to a message bound to a path, and do not cost it a try.
	hm.handleOutbound(outboundRetry{vpnAddr: target}, true)
	assert.Len(t, *sent, 1)
	assert.Equal(t, int64(2), hh.counter)

	// A retry left over from an earlier attempt at this peer is not this handshake's.
	hm.handleOutbound(outboundRetry{vpnAddr: target, attempt: 7}, false)
	assert.Len(t, *sent, 1)

	hh.counter = hm.config.retries
	hm.handleOutbound(retry, false)
	assert.Len(t, *sent, 1)
	assert.Nil(t, hm.queryVpnIp(target), "out of tries, it is given up")
	assert.Nil(t, hm.queryIndex(99))
}

// completedHybridInitiator drives a real HandshakeIXHybrid initiator Machine to completion (NeedsConfirmation == true).
func completedHybridInitiator(t *testing.T) *handshake.Machine {
	t.Helper()
	if !cert.Curve_Ed25519_MLKEM768_MLDSA65.Known() {
		t.Skip("Ed25519_MLKEM768_MLDSA65 curve not compiled in this build")
	}
	ca, _, caKey, _ := cert_test.NewTestCaCert(cert.Version2, cert.Curve_Ed25519_MLKEM768_MLDSA65, time.Time{}, time.Time{}, nil, nil, nil)
	pool := cert_test.NewTestCAPool(ca)
	verify := func(c cert.Certificate) (*cert.CachedCertificate, error) {
		return pool.VerifyCertificate(time.Now(), c)
	}
	ncs, err := newCipherSuite(cert.Curve_Ed25519_MLKEM768_MLDSA65, false, "aesgcm", false)
	require.NoError(t, err)

	makeCred := func(name, cidr string) *handshake.Credential {
		c, _, privPEM, _ := cert_test.NewTestCert(cert.Version2, cert.Curve_Ed25519_MLKEM768_MLDSA65, ca, caKey, name, time.Time{}, time.Time{}, []netip.Prefix{netip.MustParsePrefix(cidr)}, nil, nil)
		privKey, _, _, err := cert.UnmarshalPrivateKeyFromPEM(privPEM)
		require.NoError(t, err)
		hsBytes, err := c.MarshalForHandshakes()
		require.NoError(t, err)
		cred, err := handshake.NewCredential(c, hsBytes, privKey, ncs)
		require.NoError(t, err)
		return cred
	}

	initCred := makeCred("initiator", "10.0.0.1/24")
	respCred := makeCred("responder", "10.0.0.2/24")

	initM, err := handshake.NewMachine(cert.Version2, func(cert.Version) *handshake.Credential { return initCred }, verify, func() (uint32, error) { return 99, nil }, true, header.HandshakeIXHybrid)
	require.NoError(t, err)
	respM, err := handshake.NewMachine(cert.Version2, func(cert.Version) *handshake.Credential { return respCred }, verify, func() (uint32, error) { return 7, nil }, false, header.HandshakeIXHybrid)
	require.NoError(t, err)

	msg1, err := initM.Initiate(nil)
	require.NoError(t, err)
	msg2, res, err := respM.ProcessPacket(nil, msg1)
	require.NoError(t, err)
	require.Nil(t, res)
	_, res, err = initM.ProcessPacket(nil, msg2)
	require.NoError(t, err)
	require.NotNil(t, res)
	require.True(t, initM.NeedsConfirmation())
	return initM
}

// An initiator whose own message finished the handshake (e.g., msg3 of ix_hybrid) stays out of mainHostMap
// and holds its queued packets until a valid encrypted packet from the responder confirms it.
// If the peer never confirms, it times out cleanly without touching any existing tunnel in mainHostMap.
func TestConfirming(t *testing.T) {
	target := netip.MustParseAddr("10.0.0.2")
	via := ViaSender{UdpAddr: netip.MustParseAddrPort("192.0.2.1:4242")}
	confirming := func(t *testing.T) (*HandshakeManager, *HandshakeHostInfo, *[][]byte, outboundRetry) {
		hm, _ := newFragTestManager(t)
		hm.f.hostMap = hm.mainHostMap
		hm.f.lightHouse = hm.lightHouse
		hh, sent := outboundTestHandshake(t, hm, target)
		hh.machine = completedHybridInitiator(t)
		cs := &ConnectionState{window: NewBits(ReplayWindow)}
		hh.hostinfo.ConnectionState = cs
		hh.hostinfo.remoteIndexId = 7
		hh.hostinfo.SetRemote(via.UdpAddr)
		hh.confirmingCS.Store(cs)
		hm.vpnIps[target] = hh
		return hm, hh, sent, outboundRetry{vpnAddr: target, attempt: 1}
	}

	t.Run("it stays in vpnIps and indexes and out of mainHostMap until confirmed", func(t *testing.T) {
		hm, hh, _, retry := confirming(t)
		assert.Same(t, hh, hm.handshakeForRetry(retry, false))
		assert.Same(t, hh, hm.queryVpnIp(target))
		assert.Same(t, hh, hm.queryIndex(99))
		assert.Nil(t, hm.mainHostMap.QueryIndex(99), "not published to mainHostMap yet")
		assert.Nil(t, hm.mainHostMap.QueryVpnAddr(target), "not usable for outbound traffic yet")

		// Lighthouse triggers are ignored while confirming on a bound return path.
		hm.handleOutbound(outboundRetry{vpnAddr: target}, true)
		assert.Equal(t, int64(1), hh.counter)
	})

	t.Run("confirmInitiator promotes the tunnel and flushes queued packets once", func(t *testing.T) {
		hm, hh, _, retry := confirming(t)
		var flushed [][]byte
		hh.packetStore = []*cachedPacket{
			{
				messageType: header.Message,
				packet:      []byte("pkt1"),
				callback: func(_ header.MessageType, _ header.MessageSubType, hi *HostInfo, p, _, _ []byte) {
					assert.Same(t, hh.hostinfo, hi)
					flushed = append(flushed, p)
				},
			},
		}

		assert.True(t, hm.confirmInitiator(hh, via))
		assert.Nil(t, hm.queryVpnIp(target), "removed from pending vpnIps")
		assert.Nil(t, hm.queryIndex(99), "removed from pending indexes")
		assert.Same(t, hh.hostinfo, hm.mainHostMap.QueryIndex(99), "promoted to mainHostMap")
		assert.Same(t, hh.hostinfo, hm.mainHostMap.QueryVpnAddr(target))
		assert.Equal(t, [][]byte{[]byte("pkt1")}, flushed, "queued packets flushed on confirmation")

		// A concurrent confirmation call is a safe no-op returning true (tunnel is live) and does not re-flush.
		assert.True(t, hm.confirmInitiator(hh, via))
		assert.Len(t, flushed, 1)

		// A previously scheduled retry tick is now a no-op.
		hm.handleOutbound(retry, false)
		assert.Zero(t, testCountTimerWheelEntries(hm.OutboundHandshakeTimer))
	})

	t.Run("out of tries without an existing tunnel cleans up and marks ECMP down", func(t *testing.T) {
		hm, hh, sent, retry := confirming(t)
		require.True(t, hm.ecmpGateways.isUp(target))
		before := hm.metricTimedOut.Count()
		hh.counter = hm.config.retries
		hm.handleOutbound(retry, false)
		assert.Nil(t, hm.queryVpnIp(target))
		assert.Nil(t, hm.queryIndex(99))
		assert.Nil(t, hm.mainHostMap.QueryIndex(99))
		assert.False(t, hm.ecmpGateways.isUp(target), "ECMP gateway marked down when no active tunnel remains")
		assert.Equal(t, int64(1), hm.metricTimedOut.Count()-before)
		assert.Empty(t, *sent)
		assert.False(t, hm.confirmInitiator(hh, via), "timed-out handshake cannot be promoted")
	})

	t.Run("out of tries preserves an existing healthy tunnel and ECMP gateway state", func(t *testing.T) {
		hm, hh, sent, retry := confirming(t)
		require.True(t, hm.ecmpGateways.isUp(target))

		existing := &HostInfo{
			vpnAddrs:        []netip.Addr{target},
			localIndexId:    100,
			remoteIndexId:   200,
			remotes:         hm.lightHouse.QueryCache([]netip.Addr{target}),
			ConnectionState: &ConnectionState{window: NewBits(ReplayWindow)},
		}
		hm.mainHostMap.Lock()
		hm.mainHostMap.unlockedAddHostInfo(existing, hm.f)
		hm.mainHostMap.Unlock()

		hh.counter = hm.config.retries
		hm.handleOutbound(retry, false)

		assert.Nil(t, hm.queryVpnIp(target))
		assert.Nil(t, hm.queryIndex(99))
		assert.Nil(t, hm.mainHostMap.QueryIndex(99))
		assert.Same(t, existing, hm.mainHostMap.QueryVpnAddr(target), "existing healthy tunnel remains active")
		assert.True(t, hm.ecmpGateways.isUp(target), "ECMP gateway stays up while existing tunnel is active")
		assert.Empty(t, *sent)
	})

	t.Run("handleConfirmingRecvError cleans up confirming handshake without touching existing tunnel", func(t *testing.T) {
		hm, hh, _, _ := confirming(t)
		existing := &HostInfo{
			vpnAddrs:        []netip.Addr{target},
			localIndexId:    100,
			remoteIndexId:   200,
			remotes:         hm.lightHouse.QueryCache([]netip.Addr{target}),
			ConnectionState: &ConnectionState{window: NewBits(ReplayWindow)},
		}
		hm.mainHostMap.Lock()
		hm.mainHostMap.unlockedAddHostInfo(existing, hm.f)
		hm.mainHostMap.Unlock()

		// Spoofed source address is ignored.
		spoofed := netip.MustParseAddrPort("198.51.100.9:4242")
		assert.True(t, hm.handleConfirmingRecvError(7, spoofed))
		assert.Same(t, hh, hm.queryIndex(99), "spoofed RecvError must not delete confirming handshake")

		// Real source address cleans up only the confirming handshake.
		assert.True(t, hm.handleConfirmingRecvError(7, via.UdpAddr))
		assert.Nil(t, hm.queryIndex(99))
		assert.Nil(t, hm.queryVpnIp(target))
		assert.Same(t, existing, hm.mainHostMap.QueryVpnAddr(target), "existing tunnel untouched")
	})

	t.Run("DeleteHostInfo prevents concurrent promotion and reports false once promoted", func(t *testing.T) {
		// Case 1: still unconfirmed -> deleted from hm, subsequent confirmInitiator is a no-op, existing tunnel untouched.
		hm, hh, _, _ := confirming(t)
		existing := &HostInfo{
			vpnAddrs:        []netip.Addr{target},
			localIndexId:    100,
			remoteIndexId:   200,
			remotes:         hm.lightHouse.QueryCache([]netip.Addr{target}),
			ConnectionState: &ConnectionState{window: NewBits(ReplayWindow)},
		}
		hm.mainHostMap.Lock()
		hm.mainHostMap.unlockedAddHostInfo(existing, hm.f)
		hm.mainHostMap.Unlock()

		assert.True(t, hm.DeleteHostInfo(hh.hostinfo))
		assert.Nil(t, hm.queryIndex(99))
		assert.Nil(t, hm.queryVpnIp(target))
		assert.False(t, hm.confirmInitiator(hh, via), "deleted handshake cannot be promoted")
		assert.Same(t, existing, hm.mainHostMap.QueryVpnAddr(target), "existing tunnel untouched")

		// Case 2: already promoted concurrently -> returns false so caller can close live tunnel.
		hm2, hh2, _, _ := confirming(t)
		require.True(t, hm2.confirmInitiator(hh2, via))
		require.Same(t, hh2.hostinfo, hm2.mainHostMap.QueryIndex(99))
		assert.False(t, hm2.DeleteHostInfo(hh2.hostinfo))
		assert.Same(t, hh2.hostinfo, hm2.mainHostMap.QueryIndex(99), "live tunnel teardown stays with caller")
	})

	t.Run("handleOutbound races cleanly with confirmInitiator", func(t *testing.T) {
		for range 50 {
			hm, hh, sent, retry := confirming(t)
			hh.counter = hm.config.retries
			before := hm.metricTimedOut.Count()

			var wg sync.WaitGroup
			var confirmed bool
			wg.Add(2)
			go func() {
				defer wg.Done()
				hm.handleOutbound(retry, false)
			}()
			go func() {
				defer wg.Done()
				confirmed = hm.confirmInitiator(hh, via)
			}()
			wg.Wait()

			timedOut := hm.metricTimedOut.Count() - before
			if confirmed {
				assert.Zero(t, timedOut, "confirmed handshake must not also time out")
				assert.Same(t, hh.hostinfo, hm.mainHostMap.QueryIndex(99))
			} else {
				assert.Equal(t, int64(1), timedOut, "unconfirmed handshake must time out once")
				assert.Nil(t, hm.mainHostMap.QueryIndex(99))
			}
			assert.Empty(t, *sent)
		}
	})

	t.Run("tryConfirmInitiator handles concurrent promotion without sending RecvError", func(t *testing.T) {
		if !cert.Curve_Ed25519_MLKEM768_MLDSA65.Known() {
			t.Skip("Ed25519_MLKEM768_MLDSA65 curve not compiled in this build")
		}
		hm, conn := newFragTestManager(t)
		hm.f.hostMap = hm.mainHostMap
		hm.f.lightHouse = hm.lightHouse
		hm.f.outside = conn

		ca, _, caKey, _ := cert_test.NewTestCaCert(cert.Version2, cert.Curve_Ed25519_MLKEM768_MLDSA65, time.Time{}, time.Time{}, nil, nil, nil)
		pool := cert.NewCAPool()
		require.NoError(t, pool.AddCA(ca))
		verify := func(c cert.Certificate) (*cert.CachedCertificate, error) {
			return pool.VerifyCertificate(time.Now(), c)
		}
		ncs, err := newCipherSuite(cert.Curve_Ed25519_MLKEM768_MLDSA65, false, "aes", false)
		require.NoError(t, err)
		makeCred := func(name, cidr string) *handshake.Credential {
			c, _, privPEM, _ := cert_test.NewTestCert(cert.Version2, cert.Curve_Ed25519_MLKEM768_MLDSA65, ca, caKey, name, time.Time{}, time.Time{}, []netip.Prefix{netip.MustParsePrefix(cidr)}, nil, nil)
			privKey, _, _, err := cert.UnmarshalPrivateKeyFromPEM(privPEM)
			require.NoError(t, err)
			hsBytes, err := c.MarshalForHandshakes()
			require.NoError(t, err)
			cred, err := handshake.NewCredential(c, hsBytes, privKey, ncs)
			require.NoError(t, err)
			return cred
		}

		initCred := makeCred("init", "10.0.0.1/24")
		respCred := makeCred("resp", "10.0.0.2/24")
		initM, err := handshake.NewMachine(cert.Version2, func(cert.Version) *handshake.Credential { return initCred }, verify, func() (uint32, error) { return 99, nil }, true, header.HandshakeIXHybrid)
		require.NoError(t, err)
		respM, err := handshake.NewMachine(cert.Version2, func(cert.Version) *handshake.Credential { return respCred }, verify, func() (uint32, error) { return 7, nil }, false, header.HandshakeIXHybrid)
		require.NoError(t, err)

		msg1, err := initM.Initiate(nil)
		require.NoError(t, err)
		msg2, _, err := respM.ProcessPacket(nil, msg1)
		require.NoError(t, err)
		msg3, initRes, err := initM.ProcessPacket(nil, msg2)
		require.NoError(t, err)
		_, respRes, err := respM.ProcessPacket(nil, msg3)
		require.NoError(t, err)

		initCS, err := newConnectionStateFromResult(initRes)
		require.NoError(t, err)
		respCS, err := newConnectionStateFromResult(respRes)
		require.NoError(t, err)

		hh, _ := outboundTestHandshake(t, hm, target)
		hh.machine = initM
		hh.hostinfo.ConnectionState = initCS
		hh.hostinfo.remoteIndexId = 7
		hh.hostinfo.SetRemote(via.UdpAddr)
		hh.confirmingCS.Store(initCS)
		hm.vpnIps[target] = hh

		// Promote hh into mainHostMap (simulating another reader goroutine confirming first).
		require.True(t, hm.confirmInitiator(hh, via))
		require.Nil(t, hm.queryIndex(99))
		require.Same(t, hh.hostinfo, hm.mainHostMap.QueryIndex(99))

		// Build a valid encrypted packet from responder to initiator's localIndexId (99).
		payload := []byte("hello after promotion")
		pkt := header.Encode(make([]byte, header.Len), header.Version, header.Message, header.MessageNone, 99, 4)
		pkt, err = respCS.eKey.EncryptDanger(pkt, pkt, payload, 4, make([]byte, 12))
		require.NoError(t, err)

		rxc := &rxContext{
			h:            &header.H{},
			nb:           make([]byte, 12),
			hostmapCache: map[uint32]*HostInfo{},
		}
		require.NoError(t, rxc.h.Parse(pkt))

		hi, out, ok := hm.f.tryConfirmInitiator(via, pkt, rxc)
		assert.True(t, ok, "concurrently promoted index should decrypt instead of failing")
		assert.Same(t, hh.hostinfo, hi)
		assert.Equal(t, payload, out)
		assert.Empty(t, conn.take(), "must not send RecvError for concurrently promoted tunnel")
	})

	t.Run("it reads no more handshake messages", func(t *testing.T) {
		hm, hh, _, _ := confirming(t)
		hm.continueAsInitiator(via, hh, make([]byte, header.Len+50), false)
		assert.Same(t, hh, hm.queryIndex(99), "a late copy of msg2 does not disturb it")
	})
}

func TestBuildInitialPacketFailure(t *testing.T) {
	target := netip.MustParseAddr("10.0.0.2")

	t.Run("missing credential keeps retrying", func(t *testing.T) {
		hm, _ := newFragTestManager(t)
		hm.f.pki.cs.Store(&CertState{initiatingVersion: cert.Version2})

		hh := &HandshakeHostInfo{
			attempt:  1,
			hostinfo: &HostInfo{vpnAddrs: []netip.Addr{target}, remotes: hm.lightHouse.QueryCache([]netip.Addr{target})},
		}
		hm.vpnIps[target] = hh
		retry := outboundRetry{vpnAddr: target, attempt: 1}

		hm.handleOutbound(retry, false)
		assert.Same(t, hh, hm.queryVpnIp(target), "handshake stays pending to retry")
		assert.Nil(t, hh.machine)
		assert.Equal(t, 1, testCountTimerWheelEntries(hm.OutboundHandshakeTimer))
	})

	t.Run("fatal failure after machine is attached abandons immediately", func(t *testing.T) {
		hm, _ := newFragTestManager(t)
		cs := hm.f.pki.getCertState()
		badCred := *cs.v2Credential
		// Oversized cert bytes exceed Noise's max message size, causing machine.Initiate(nil) to fail
		// after hh.machine is attached.
		badCred.Bytes = make([]byte, 70000)
		hm.f.pki.cs.Store(&CertState{initiatingVersion: cert.Version2, v2Credential: &badCred})

		hh := &HandshakeHostInfo{
			attempt:  1,
			hostinfo: &HostInfo{vpnAddrs: []netip.Addr{target}, remotes: hm.lightHouse.QueryCache([]netip.Addr{target})},
		}
		hm.vpnIps[target] = hh
		retry := outboundRetry{vpnAddr: target, attempt: 1}

		hm.handleOutbound(retry, false)
		assert.NotNil(t, hh.machine, "machine was attached before failure")
		assert.Nil(t, hm.queryVpnIp(target), "pending handshake deleted immediately")
		assert.Empty(t, hm.indexes, "allocated index cleaned up")
		assert.Zero(t, testCountTimerWheelEntries(hm.OutboundHandshakeTimer), "not re-added to timer wheel")
	})
}
