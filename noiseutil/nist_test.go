package noiseutil

import (
	"testing"

	"github.com/flynn/noise"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestDHP256InvalidPeerKeyRejected(t *testing.T) {
	suite := noise.NewCipherSuite(DHP256, noise.CipherAESGCM, noise.HashSHA256)
	initStatic, err := DHP256.GenerateKeypair(nil)
	require.NoError(t, err)
	respStatic, err := DHP256.GenerateKeypair(nil)
	require.NoError(t, err)

	// Direct DH with an invalid peer public key must return *noise.PeerDHError.
	badKey := make([]byte, DHP256.DHLen())
	_, err = DHP256.DH(initStatic.Private, badKey)
	var peerErr *noise.PeerDHError
	require.ErrorAs(t, err, &peerErr)

	_, err = DHP256PKCS11.DH([]byte("pkcs11:token=test"), badKey)
	peerErr = nil
	require.ErrorAs(t, err, &peerErr)

	// Within a Noise handshake, an invalid peer ephemeral key must be classified as
	// ErrHandshakeMessageRejected and leave the HandshakeState usable for the real msg2.
	hsI, err := noise.NewHandshakeState(noise.Config{
		CipherSuite:   suite,
		Pattern:       noise.HandshakeIX,
		Initiator:     true,
		StaticKeypair: initStatic,
	})
	require.NoError(t, err)
	hsR, err := noise.NewHandshakeState(noise.Config{
		CipherSuite:   suite,
		Pattern:       noise.HandshakeIX,
		Initiator:     false,
		StaticKeypair: respStatic,
	})
	require.NoError(t, err)

	msg1, _, _, err := hsI.WriteMessage(nil, []byte("hello"))
	require.NoError(t, err)
	_, _, _, err = hsR.ReadMessage(nil, msg1)
	require.NoError(t, err)
	msg2, _, _, err := hsR.WriteMessage(nil, []byte("world"))
	require.NoError(t, err)

	corrupt := append([]byte(nil), msg2...)
	copy(corrupt[:DHP256.DHLen()], badKey)
	_, _, _, err = hsI.ReadMessage(nil, corrupt)
	require.ErrorIs(t, err, noise.ErrHandshakeMessageRejected)

	pt, cs1, cs2, err := hsI.ReadMessage(nil, msg2)
	require.NoError(t, err)
	assert.Equal(t, []byte("world"), pt)
	assert.NotNil(t, cs1)
	assert.NotNil(t, cs2)
}
