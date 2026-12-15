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

// outboundTestHandshake returns an initiator's handshake with target whose outbound message is a later one, bound to
// a path that records what it is given.
func outboundTestHandshake(t *testing.T, hm *HandshakeManager, target netip.Addr) (*kemHandshake, *[][]byte) {
	t.Helper()
	msg := make([]byte, header.Len, header.Len+100)
	header.Encode(msg, header.Version, header.Handshake, header.HandshakeIX1MLKEM, 7, 3)
	msg = append(msg, make([]byte, 100)...)

	var sent [][]byte
	hi := &HostInfo{
		vpnAddrs:     []netip.Addr{target},
		localIndexId: 99,
	}
	hi.SetRemotes(hm.lightHouse.QueryCache([]netip.Addr{target}))
	hh := &kemHandshake{
		HandshakeHostInfo: HandshakeHostInfo{
			counter:  1,
			machine:  testMachine(t, true),
			hostinfo: hi,
		},
		attempt: 1,
		outbound: &outboundMessage{msg: msg, sendOnReturnPath: func(p []byte) error {
			sent = append(sent, p)
			return nil
		}},
	}
	hm.kem.indexes[99] = hh
	hm.pendingIndexes.Store(uint32(99), hh)
	return hh, &sent
}

// A message an initiator wrote after its first is what its retries send, by the one path it is bound to, for as many
// tries as a first message gets.
func TestRetrySendsOutboundMessage(t *testing.T) {
	hm, conn := newFragTestManager(t)
	target := netip.MustParseAddr("10.0.0.2")
	hh, sent := outboundTestHandshake(t, hm, target)
	hm.kem.vpnIps[target] = hh
	retry := outboundRetry{vpnAddr: target, attempt: 1}

	hm.kem.handleOutbound(retry, false)
	require.Len(t, *sent, 1)
	assert.Equal(t, hh.outbound.msg, (*sent)[0])
	assert.Empty(t, conn.take(), "it goes nowhere else")
	assert.Equal(t, int64(2), hh.counter)
	assert.Equal(t, 1, testCountTimerWheelEntries(hm.kem.OutboundHandshakeTimer), "and is tried again later")

	// New addresses from a lighthouse are no use to a message bound to a path, and do not cost it a try.
	hm.kem.handleOutbound(outboundRetry{vpnAddr: target}, true)
	assert.Len(t, *sent, 1)
	assert.Equal(t, int64(2), hh.counter)

	// A retry left over from an earlier attempt at this peer is not this handshake's.
	hm.kem.handleOutbound(outboundRetry{vpnAddr: target, attempt: 7}, false)
	assert.Len(t, *sent, 1)

	hh.counter = hm.config.retries
	hm.kem.handleOutbound(retry, false)
	assert.Len(t, *sent, 1)
	assert.Nil(t, hm.kem.queryVpnIp(target), "out of tries, it is given up")
	assert.Nil(t, hm.kem.queryIndex(99))
}

// completedHybridInitiator drives a real HandshakeIX1MLKEM initiator Machine to completion (NeedsConfirmation == true).
func completedHybridInitiator(t *testing.T) *handshake.Machine {
	t.Helper()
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
	_, res, err = initM.ProcessPacket(nil, msg2)
	require.NoError(t, err)
	require.NotNil(t, res)
	require.True(t, initM.NeedsConfirmation())
	return initM
}

// An initiator whose own message finished the handshake has its tunnel but is not done: it is kept under its index
// until the peer is heard on the tunnel, and its tunnel is closed if the peer never is.
func TestConfirming(t *testing.T) {
	target := netip.MustParseAddr("10.0.0.2")
	confirming := func(t *testing.T) (*HandshakeManager, *kemHandshake, *[][]byte, outboundRetry) {
		hm, _ := newFragTestManager(t)
		hm.f.hostMap = hm.mainHostMap
		hm.f.lightHouse = hm.lightHouse
		hh, sent := outboundTestHandshake(t, hm, target)
		hh.machine = completedHybridInitiator(t)
		hh.hostinfo.ConnectionState = &ConnectionState{window: NewBits(ReplayWindow)}
		hm.mainHostMap.unlockedAddHostInfo(hh.hostinfo, hm.f)
		return hm, hh, sent, outboundRetry{vpnAddr: target, attempt: 1, confirmingIndex: 99}
	}

	t.Run("it is found by its index, not by the peer's address", func(t *testing.T) {
		hm, hh, _, retry := confirming(t)
		assert.Same(t, hh, hm.kem.handshakeForRetry(retry, false))
		assert.Nil(t, hm.kem.handshakeForRetry(outboundRetry{vpnAddr: target, attempt: 1}, false))

		// The next handshake with the peer is another attempt, which this one's retries leave alone.
		next := &kemHandshake{attempt: 2, HandshakeHostInfo: HandshakeHostInfo{hostinfo: &HostInfo{vpnAddrs: []netip.Addr{target}}}}
		hm.kem.vpnIps[target] = next
		assert.Same(t, hh, hm.kem.handshakeForRetry(retry, false))
		assert.Same(t, next, hm.kem.handshakeForRetry(outboundRetry{vpnAddr: target}, true), "and a lighthouse trigger is for that one")
	})

	t.Run("a retry finds the peer was heard", func(t *testing.T) {
		hm, hh, sent, retry := confirming(t)
		hh.hostinfo.ConnectionState.window.Update(nil, uint64(hh.machine.MessageIndex())+1)
		hm.kem.handleOutbound(retry, false)
		assert.Nil(t, hm.kem.queryIndex(99), "the handshake is over")
		assert.Same(t, hh.hostinfo, hm.mainHostMap.QueryIndex(99), "and its tunnel stays")
		assert.Empty(t, *sent)
		assert.Zero(t, testCountTimerWheelEntries(hm.kem.OutboundHandshakeTimer))
	})

	t.Run("a TestReply ends it at once", func(t *testing.T) {
		hm, hh, _, _ := confirming(t)
		hm.testReplyReceived(hh.hostinfo)
		assert.Same(t, hh, hm.kem.queryIndex(99), "nothing has decrypted yet")

		hh.hostinfo.ConnectionState.window.Update(nil, uint64(hh.machine.MessageIndex())+1)
		hm.testReplyReceived(&HostInfo{localIndexId: 99})
		assert.Same(t, hh, hm.kem.queryIndex(99), "another tunnel's reply is not this one's")
		hm.testReplyReceived(hh.hostinfo)
		assert.Nil(t, hm.kem.queryIndex(99))
	})

	t.Run("a tunnel closed meanwhile ends it", func(t *testing.T) {
		hm, hh, sent, retry := confirming(t)
		hm.f.closeTunnel(hh.hostinfo)
		hm.kem.handleOutbound(retry, false)
		assert.Nil(t, hm.kem.queryIndex(99))
		assert.Empty(t, *sent)
	})

	t.Run("out of tries, its tunnel is closed", func(t *testing.T) {
		hm, hh, sent, retry := confirming(t)
		require.True(t, hm.ecmpGateways.isUp(target))
		before := hm.metricTimedOut.Count()
		hh.counter = hm.config.retries
		hm.kem.handleOutbound(retry, false)
		assert.Nil(t, hm.kem.queryIndex(99))
		assert.Nil(t, hm.mainHostMap.QueryIndex(99), "the tunnel is closed")
		assert.False(t, hm.ecmpGateways.isUp(target), "ECMP gateway marked down when no active tunnel remains")
		assert.Equal(t, int64(1), hm.metricTimedOut.Count()-before)
		assert.Empty(t, *sent)
	})

	t.Run("out of tries after a newer tunnel is installed does not mark ECMP gateway down", func(t *testing.T) {
		hm, hh, sent, retry := confirming(t)
		require.True(t, hm.ecmpGateways.isUp(target))

		// A newer handshake installs a replacement tunnel for target while hh is still confirming.
		newer := &HostInfo{
			vpnAddrs:        []netip.Addr{target},
			localIndexId:    100,
			remoteIndexId:   200,
			ConnectionState: &ConnectionState{window: NewBits(ReplayWindow)},
		}
		newer.SetRemotes(hm.lightHouse.QueryCache([]netip.Addr{target}))
		hm.mainHostMap.Lock()
		hm.mainHostMap.unlockedAddHostInfo(newer, hm.f)
		hm.mainHostMap.Unlock()

		hh.counter = hm.config.retries
		hm.kem.handleOutbound(retry, false)

		assert.Nil(t, hm.kem.queryIndex(99))
		assert.Nil(t, hm.mainHostMap.QueryIndex(99), "stale confirming tunnel is closed")
		assert.Same(t, newer, hm.mainHostMap.QueryVpnAddr(target), "newer tunnel remains active")
		assert.True(t, hm.ecmpGateways.isUp(target), "ECMP gateway stays up while newer tunnel is active")
		assert.Empty(t, *sent)
	})

	t.Run("it reads no more handshake messages", func(t *testing.T) {
		hm, hh, _, _ := confirming(t)
		// Its Machine is not waiting for the peer; here because it never started, in life because it is complete.
		hm.kem.continueAsInitiator(ViaSender{UdpAddr: netip.MustParseAddrPort("192.0.2.1:4242")}, hh, make([]byte, header.Len+50), false)
		assert.Same(t, hh, hm.kem.queryIndex(99), "a late copy of msg2 does not disturb it")
	})
}

func TestBuildInitialPacketFailure(t *testing.T) {
	target := netip.MustParseAddr("10.0.0.2")

	t.Run("missing credential keeps retrying", func(t *testing.T) {
		hm, _ := newFragTestManager(t)
		hm.f.pki.cs.Store(&CertState{initiatingVersion: cert.Version2})

		hi := &HostInfo{vpnAddrs: []netip.Addr{target}}
		hi.SetRemotes(hm.lightHouse.QueryCache([]netip.Addr{target}))
		hh := &kemHandshake{
			attempt:           1,
			HandshakeHostInfo: HandshakeHostInfo{hostinfo: hi},
		}
		hm.kem.vpnIps[target] = hh
		retry := outboundRetry{vpnAddr: target, attempt: 1}

		hm.kem.handleOutbound(retry, false)
		assert.Same(t, hh, hm.kem.queryVpnIp(target), "handshake stays pending to retry")
		assert.Nil(t, hh.machine)
		assert.Equal(t, 1, testCountTimerWheelEntries(hm.kem.OutboundHandshakeTimer))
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

		hi := &HostInfo{vpnAddrs: []netip.Addr{target}}
		hi.SetRemotes(hm.lightHouse.QueryCache([]netip.Addr{target}))
		hh := &kemHandshake{
			attempt:           1,
			HandshakeHostInfo: HandshakeHostInfo{hostinfo: hi},
		}
		hm.kem.vpnIps[target] = hh
		retry := outboundRetry{vpnAddr: target, attempt: 1}

		hm.kem.handleOutbound(retry, false)
		assert.NotNil(t, hh.machine, "machine was attached before failure")
		assert.Nil(t, hm.kem.queryVpnIp(target), "pending handshake deleted immediately")
		assert.Empty(t, hm.kem.indexes, "allocated index cleaned up")
		assert.Zero(t, testCountTimerWheelEntries(hm.kem.OutboundHandshakeTimer), "not re-added to timer wheel")
	})
}
