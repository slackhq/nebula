package nebula

import (
	"net/netip"
	"testing"
	"time"

	"github.com/slackhq/nebula/cert"
	"github.com/slackhq/nebula/cert_test"
	"github.com/slackhq/nebula/handshake"
	"github.com/slackhq/nebula/handshake/fragment"
	"github.com/slackhq/nebula/header"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// awaitMsg4TestHandshake returns a hybrid initiator's handshake with target that has read msg2: its flight is msg3,
// bound to a path that records what it is given.
func awaitMsg4TestHandshake(t *testing.T, hm *HandshakeManager, target netip.Addr) (*kemInitiator, *[][]byte) {
	t.Helper()
	msg := make([]byte, header.Len, header.Len+100)
	header.Encode(msg, header.Version, header.Handshake, header.HandshakeIX1MLKEM, 7, 3)
	msg = append(msg, make([]byte, 100)...)

	var sent [][]byte
	hs := testInitiator(hm, target)
	hs.hostinfo.localIndexId = 99
	hs.machine = testMachine(t, true)
	hs.counter = 1
	hs.timer = 1
	hs.phase = kemAwaitMsg4
	fl, err := newFlight(msg, 99, func(p []byte) error {
		sent = append(sent, p)
		return nil
	})
	require.NoError(t, err)
	hs.flight = fl
	addTestInitiator(hm, hs)
	return hs, &sent
}

// The message an initiator wrote after its first is what its tries send, by the one path it is bound to, for as many
// tries as a first message gets.
func TestRetrySendsMsg3(t *testing.T) {
	hm, conn := newFragTestManager(t)
	target := netip.MustParseAddr("10.0.0.2")
	hs, sent := awaitMsg4TestHandshake(t, hm, target)
	try := kemRetry{hs: hs, timer: hs.timer}

	hm.kem.retry(try)
	n := len(*sent)
	require.Positive(t, n)
	for _, p := range *sent {
		var h header.H
		require.NoError(t, h.Parse(p))
		assert.Equal(t, header.HandshakeIX1MLKEM, h.Subtype)
		assert.Equal(t, uint32(7), h.RemoteIndex)
		assert.Equal(t, uint64(3), h.MessageCounter)
		fh, _, err := fragment.Parse(p[header.Len:])
		require.NoError(t, err)
		assert.Equal(t, uint32(99), fh.FragID)
	}
	assert.Empty(t, conn.take(), "it goes nowhere else")
	assert.Equal(t, int64(2), hs.counter)
	assert.Equal(t, 1, testCountTimerWheelEntries(hm.kem.retryTimer), "and is tried again later")

	// New addresses from a lighthouse are no use to a message bound to a path, and do not cost it a try.
	hm.kem.trigger(target)
	assert.Len(t, *sent, n)
	assert.Equal(t, int64(2), hs.counter)

	// The try that was just used is not the handshake's next one.
	hm.kem.retry(try)
	assert.Len(t, *sent, n)
	assert.Equal(t, int64(2), hs.counter)

	hs.counter = hm.config.retries
	hm.kem.retry(kemRetry{hs: hs, timer: hs.timer})
	assert.Len(t, *sent, n)
	assert.Nil(t, hm.kem.initiator(target), "out of tries, it is given up")
	assert.Nil(t, hm.kem.pending(99))
	assert.Equal(t, kemEnded, hs.phase)
	assert.Zero(t, pendingIndexes(hm))

	// Nor is a try of a handshake that ended.
	hm.kem.retry(kemRetry{hs: hs, timer: hs.timer})
	assert.Len(t, *sent, n)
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

// An initiator waiting for msg4 has no tunnel: it stays pending, out of the main hostmap, until msg4 reads. If msg4
// never arrives the handshake is given up without touching a tunnel that was already there.
func TestAwaitingMsg4(t *testing.T) {
	target := netip.MustParseAddr("10.0.0.2")
	via := ViaSender{UdpAddr: netip.MustParseAddrPort("192.0.2.1:4242")}
	awaiting := func(t *testing.T) (*HandshakeManager, *kemInitiator, *[][]byte) {
		hm, _ := newFragTestManager(t)
		hm.f.hostMap = hm.mainHostMap
		hm.f.lightHouse = hm.lightHouse
		hs, sent := awaitMsg4TestHandshake(t, hm, target)
		hs.machine, _, _ = awaitingMsg4HybridInitiator(t)
		return hm, hs, sent
	}

	t.Run("out of tries without an existing tunnel marks ECMP down", func(t *testing.T) {
		hm, hs, sent := awaiting(t)
		require.True(t, hm.ecmpGateways.isUp(target))
		before := hm.metricTimedOut.Count()
		hs.counter = hm.config.retries
		hm.kem.retry(kemRetry{hs: hs, timer: hs.timer})
		assert.Nil(t, hm.kem.initiator(target))
		assert.Nil(t, hm.kem.pending(99))
		assert.Nil(t, hm.mainHostMap.QueryIndex(99))
		assert.False(t, hm.ecmpGateways.isUp(target), "ECMP gateway marked down when no active tunnel remains")
		assert.Equal(t, int64(1), hm.metricTimedOut.Count()-before)
		assert.True(t, hs.packetStore == nil)
		assert.Empty(t, *sent)
	})

	t.Run("out of tries preserves an existing healthy tunnel and ECMP gateway state", func(t *testing.T) {
		hm, hs, sent := awaiting(t)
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

		hs.counter = hm.config.retries
		hm.kem.retry(kemRetry{hs: hs, timer: hs.timer})

		assert.Nil(t, hm.kem.initiator(target))
		assert.Nil(t, hm.kem.pending(99))
		assert.Nil(t, hm.mainHostMap.QueryIndex(99))
		assert.Same(t, existing, hm.mainHostMap.QueryVpnAddr(target), "existing tunnel remains active")
		assert.True(t, hm.ecmpGateways.isUp(target), "ECMP gateway stays up while existing tunnel is active")
		assert.Empty(t, *sent)
	})

	t.Run("only msg4 is read", func(t *testing.T) {
		hm, hs, _ := awaiting(t)
		deliver := func(counter uint64) {
			pkt := header.Encode(make([]byte, header.Len+50), header.Version, header.Handshake, header.HandshakeIX1MLKEM, 99, counter)
			var h header.H
			require.NoError(t, h.Parse(pkt))
			hm.HandleIncoming(via, pkt, &h)
		}
		// A late copy of msg2, by another path say, is not what the handshake waits for.
		deliver(2)
		// Something that claims to be msg4 and is not does not read, and costs nothing but the look.
		deliver(4)
		assert.Same(t, hs, hm.kem.pending(99))
		assert.Equal(t, kemAwaitMsg4, hs.phase)
		assert.False(t, hs.machine.Failed())
		assert.Nil(t, hm.mainHostMap.QueryVpnAddr(target))
	})

	t.Run("a tunnel torn down by hand ends the handshake", func(t *testing.T) {
		hm, hs, _ := awaiting(t)
		flight := hs.flight
		hm.DeleteHostInfo(hs.hostinfo)
		assert.Nil(t, hm.kem.initiator(target))
		assert.Nil(t, hm.kem.pending(99))
		assert.Equal(t, kemEnded, hs.phase)
		assert.False(t, flight.wantsRepair(), "repairs of its message are dropped")
	})
}

// A msg1 that can not be written yet, or at all, leaves the handshake pending without an index: every try starts
// over, and the handshake is given up when it has had its tries, as one that was never answered is. Giving up at
// once would have the next packet for the peer start it again.
func TestMsg1CanNotBeWritten(t *testing.T) {
	if !cert.Curve_Ed25519_MLKEM768_MLDSA65.Known() {
		t.Skip("Ed25519_MLKEM768_MLDSA65 curve not compiled in this build")
	}
	target := netip.MustParseAddr("10.0.0.2")

	ca, _, caKey, _ := cert_test.NewTestCaCert(cert.Version2, cert.Curve_Ed25519_MLKEM768_MLDSA65, time.Time{}, time.Time{}, nil, nil, nil)
	c, _, keyPEM, _ := cert_test.NewTestCert(cert.Version2, cert.Curve_Ed25519_MLKEM768_MLDSA65, ca, caKey, "me", time.Time{}, time.Time{}, []netip.Prefix{netip.MustParsePrefix("10.0.0.1/24")}, nil, nil)
	key, _, curve, err := cert.UnmarshalPrivateKeyFromPEM(keyPEM)
	require.NoError(t, err)
	cs, err := newCertState(cert.Version2, nil, c, false, curve, key, "aes")
	require.NoError(t, err)
	// A certificate too big for a handshake message: the Machine takes an index, then fails to write msg1.
	tooBig := *cs.v2Credential
	tooBig.Bytes = make([]byte, 70000)

	for name, state := range map[string]*CertState{
		"no certificate":           {initiatingVersion: cert.Version2},
		"a message noise will not": {initiatingVersion: cert.Version2, v2Credential: &tooBig},
	} {
		t.Run(name, func(t *testing.T) {
			hm, conn := newFragTestManager(t)
			hm.f.pki.cs.Store(state)
			hm.f.hostMap = hm.mainHostMap
			require.True(t, hm.ecmpGateways.isUp(target))
			before := hm.metricTimedOut.Count()

			hs := testInitiator(hm, target)
			addTestInitiator(hm, hs)
			for try := int64(1); try <= hm.config.retries; try++ {
				hm.kem.retry(kemRetry{hs: hs, timer: hs.timer})
				assert.Equal(t, try, hs.counter)
				assert.Same(t, hs, hm.kem.initiator(target), "the handshake stays pending")
				assert.Equal(t, kemIdle, hs.phase)
				assert.Nil(t, hs.machine)
				assert.Zero(t, pendingIndexes(hm), "holding no index")
				assert.Zero(t, hs.hostinfo.localIndexId)
			}
			assert.Equal(t, int(hm.config.retries), testCountTimerWheelEntries(hm.kem.retryTimer), "a try was set after each")
			assert.Empty(t, conn.take())

			hm.kem.retry(kemRetry{hs: hs, timer: hs.timer})
			assert.Nil(t, hm.kem.initiator(target), "out of tries, it is given up")
			assert.Equal(t, int64(1), hm.metricTimedOut.Count()-before)
			assert.False(t, hm.ecmpGateways.isUp(target))
		})
	}
}
