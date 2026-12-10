package nebula

import (
	"net/netip"
	"testing"
	"time"

	"github.com/slackhq/nebula/cert"
	"github.com/slackhq/nebula/cert_test"
	"github.com/slackhq/nebula/handshake"
	"github.com/slackhq/nebula/header"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// outboundTestHandshake returns a hybrid initiator's handshake with target whose outbound message is msg3, bound to
// a path that records what it is given.
func outboundTestHandshake(t *testing.T, hm *HandshakeManager, target netip.Addr) (*hybridOutbound, *[][]byte) {
	t.Helper()
	msg := make([]byte, header.Len, header.Len+100)
	header.Encode(msg, header.Version, header.Handshake, header.HandshakeIX1MLKEM, 7, 3)
	msg = append(msg, make([]byte, 100)...)

	var sent [][]byte
	hh := &hybridOutbound{
		HandshakeHostInfo: HandshakeHostInfo{
			counter: 1,
			machine: testMachine(t, true),
			hostinfo: &HostInfo{
				vpnAddrs:     []netip.Addr{target},
				localIndexId: 99,
				remotes:      hm.lightHouse.QueryCache([]netip.Addr{target}),
			},
		},
		attempt: 1,
		outbound: &outboundMessage{msg: msg, sendOnReturnPath: func(p []byte) error {
			sent = append(sent, p)
			return nil
		}},
	}
	hm.hybrid.outboundByIndex[99] = hh
	hm.pendingIndexes.Store(uint32(99), hh)
	return hh, &sent
}

// A message an initiator wrote after its first is what its retries send, by the one path it is bound to, for as many
// tries as a first message gets.
func TestRetrySendsOutboundMessage(t *testing.T) {
	hm, conn := newFragTestManager(t)
	target := netip.MustParseAddr("10.0.0.2")
	hh, sent := outboundTestHandshake(t, hm, target)
	hm.hybrid.outboundByVpn[target] = hh
	retry := outboundRetry{vpnAddr: target, attempt: 1}

	hm.hybrid.handleOutbound(retry, false)
	require.Len(t, *sent, 1)
	assert.Equal(t, hh.outbound.msg, (*sent)[0])
	assert.Empty(t, conn.take(), "it goes nowhere else")
	assert.Equal(t, int64(2), hh.counter)
	assert.Equal(t, 1, testCountTimerWheelEntries(hm.hybrid.OutboundHandshakeTimer), "and is tried again later")

	// New addresses from a lighthouse are no use to a message bound to a path, and do not cost it a try.
	hm.hybrid.handleOutbound(outboundRetry{vpnAddr: target}, true)
	assert.Len(t, *sent, 1)
	assert.Equal(t, int64(2), hh.counter)

	// A retry left over from an earlier attempt at this peer is not this handshake's.
	hm.hybrid.handleOutbound(outboundRetry{vpnAddr: target, attempt: 7}, false)
	assert.Len(t, *sent, 1)

	hh.counter = hm.config.retries
	hm.hybrid.handleOutbound(retry, false)
	assert.Len(t, *sent, 1)
	assert.Nil(t, hm.hybrid.queryOutboundByVpn(target), "out of tries, it is given up")
	assert.Nil(t, hm.hybrid.queryOutboundByIndex(99))
}

// awaitingMsg4HybridInitiator drives a real HandshakeIX1MLKEM initiator Machine through msg2->msg3,
// leaving it waiting for msg4 before deriving transport keys.
func awaitingMsg4HybridInitiator(t *testing.T) (*handshake.Machine, *handshake.Machine, []byte) {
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

	initM, err := handshake.NewMachine(cert.Version2, func(cert.Version) *handshake.Credential { return initCred }, verify, func() (uint32, error) { return 99, nil }, true, header.HandshakeIX1MLKEM)
	require.NoError(t, err)
	respM, err := handshake.NewMachine(cert.Version2, func(cert.Version) *handshake.Credential { return respCred }, verify, func() (uint32, error) { return 7, nil }, false, header.HandshakeIX1MLKEM)
	require.NoError(t, err)

	msg1, err := initM.Initiate(nil)
	require.NoError(t, err)
	msg2, res, err := respM.ProcessPacket(nil, msg1)
	require.NoError(t, err)
	require.Nil(t, res)
	msg3, res, err := initM.ProcessPacket(nil, msg2)
	require.NoError(t, err)
	require.Nil(t, res, "initiator must wait for msg4 before deriving transport keys")
	return initM, respM, msg3
}

// An initiator waiting for msg4 stays pending in vpnIps and indexes (out of mainHostMap)
// until msg4 decrypts; if msg4 never arrives, timeout cleans up without touching any existing tunnel.
func TestAwaitingMsg4(t *testing.T) {
	target := netip.MustParseAddr("10.0.0.2")
	via := ViaSender{UdpAddr: netip.MustParseAddrPort("192.0.2.1:4242")}
	awaiting := func(t *testing.T) (*HandshakeManager, *hybridOutbound, *[][]byte, outboundRetry) {
		hm, _ := newFragTestManager(t)
		hm.f.hostMap = hm.mainHostMap
		hm.f.lightHouse = hm.lightHouse
		hh, sent := outboundTestHandshake(t, hm, target)
		initM, _, _ := awaitingMsg4HybridInitiator(t)
		hh.machine = initM
		hm.hybrid.outboundByVpn[target] = hh
		return hm, hh, sent, outboundRetry{vpnAddr: target, attempt: 1}
	}

	t.Run("out of tries without an existing tunnel marks ECMP down", func(t *testing.T) {
		hm, hh, sent, retry := awaiting(t)
		require.True(t, hm.ecmpGateways.isUp(target))
		before := hm.metricTimedOut.Count()
		hh.counter = hm.config.retries
		hm.hybrid.handleOutbound(retry, false)
		assert.Nil(t, hm.hybrid.queryOutboundByVpn(target))
		assert.Nil(t, hm.hybrid.queryOutboundByIndex(99))
		assert.Nil(t, hm.mainHostMap.QueryIndex(99))
		assert.False(t, hm.ecmpGateways.isUp(target), "ECMP gateway marked down when no active tunnel remains")
		assert.Equal(t, int64(1), hm.metricTimedOut.Count()-before)
		assert.Empty(t, *sent)
	})

	t.Run("out of tries preserves an existing healthy tunnel and ECMP gateway state", func(t *testing.T) {
		hm, hh, sent, retry := awaiting(t)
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
		hm.hybrid.handleOutbound(retry, false)

		assert.Nil(t, hm.hybrid.queryOutboundByVpn(target))
		assert.Nil(t, hm.hybrid.queryOutboundByIndex(99))
		assert.Nil(t, hm.mainHostMap.QueryIndex(99))
		assert.Same(t, existing, hm.mainHostMap.QueryVpnAddr(target), "existing tunnel remains active")
		assert.True(t, hm.ecmpGateways.isUp(target), "ECMP gateway stays up while existing tunnel is active")
		assert.Empty(t, *sent)
	})

	t.Run("a late or corrupt message does not kill the machine", func(t *testing.T) {
		hm, hh, _, _ := awaiting(t)
		bad := header.Encode(make([]byte, header.Len+50), header.Version, header.Handshake, header.HandshakeIX1MLKEM, 99, 2)
		hm.hybrid.handleInitiatorContinuation(via, hh, bad)
		assert.Same(t, hh, hm.hybrid.queryOutboundByIndex(99), "a late copy of msg2 does not disturb it")
		assert.False(t, hh.machine.Failed())
	})
}

func TestBuildInitialPacketFailure(t *testing.T) {
	if !cert.Curve_Ed25519_MLKEM768_MLDSA65.Known() {
		t.Skip("Ed25519_MLKEM768_MLDSA65 curve not compiled in this build")
	}
	target := netip.MustParseAddr("10.0.0.2")

	t.Run("missing credential keeps retrying", func(t *testing.T) {
		hm, _ := newFragTestManager(t)
		hm.f.pki.cs.Store(&CertState{initiatingVersion: cert.Version2})

		hh := &hybridOutbound{
			HandshakeHostInfo: HandshakeHostInfo{
				hostinfo: &HostInfo{vpnAddrs: []netip.Addr{target}, remotes: hm.lightHouse.QueryCache([]netip.Addr{target})},
			},
			attempt: 1,
		}
		hm.hybrid.outboundByVpn[target] = hh
		retry := outboundRetry{vpnAddr: target, attempt: 1}

		hm.hybrid.handleOutbound(retry, false)
		assert.Same(t, hh, hm.hybrid.queryOutboundByVpn(target), "handshake stays pending to retry")
		assert.Nil(t, hh.machine)
		assert.Equal(t, 1, testCountTimerWheelEntries(hm.hybrid.OutboundHandshakeTimer))
	})

	t.Run("fatal failure after machine is attached abandons immediately", func(t *testing.T) {
		ca, _, caKey, _ := cert_test.NewTestCaCert(cert.Version2, cert.Curve_Ed25519_MLKEM768_MLDSA65, time.Time{}, time.Time{}, nil, nil, nil)
		c, _, keyPEM, _ := cert_test.NewTestCert(cert.Version2, cert.Curve_Ed25519_MLKEM768_MLDSA65, ca, caKey, "me", time.Time{}, time.Time{}, []netip.Prefix{netip.MustParsePrefix("10.0.0.1/24")}, nil, nil)
		key, _, curve, err := cert.UnmarshalPrivateKeyFromPEM(keyPEM)
		require.NoError(t, err)
		cs, err := newCertState(cert.Version2, nil, c, false, curve, key, "aes")
		require.NoError(t, err)

		hm, _ := newFragTestManager(t)
		badCred := *cs.v2Credential
		// Oversized cert bytes exceed Noise's max message size, causing machine.Initiate(nil) to fail
		// after hh.machine is attached.
		badCred.Bytes = make([]byte, 70000)
		hm.f.pki.cs.Store(&CertState{initiatingVersion: cert.Version2, v2Credential: &badCred})

		hh := &hybridOutbound{
			HandshakeHostInfo: HandshakeHostInfo{
				hostinfo: &HostInfo{vpnAddrs: []netip.Addr{target}, remotes: hm.lightHouse.QueryCache([]netip.Addr{target})},
			},
			attempt: 1,
		}
		hm.hybrid.outboundByVpn[target] = hh
		retry := outboundRetry{vpnAddr: target, attempt: 1}

		hm.hybrid.handleOutbound(retry, false)
		assert.NotNil(t, hh.machine, "machine was attached before failure")
		assert.Nil(t, hm.hybrid.queryOutboundByVpn(target), "pending handshake deleted immediately")
		assert.Empty(t, hm.hybrid.outboundByIndex, "allocated index cleaned up")
		assert.Zero(t, testCountTimerWheelEntries(hm.hybrid.OutboundHandshakeTimer), "not re-added to timer wheel")
	})
}
