package handshake

import (
	"testing"

	"github.com/DefinedNet/noise"
	"github.com/slackhq/nebula/cert"
	"github.com/slackhq/nebula/header"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestSubtypeInfo(t *testing.T) {
	t.Run("IX", func(t *testing.T) {
		info, err := subtypeInfoFor(header.HandshakeIXPSK0)
		require.NoError(t, err)
		assert.Equal(t, noise.HandshakeIX.Name, info.pattern.Name)
		require.Len(t, info.msgs, 2)
		// msg1: payload + cert
		assert.True(t, info.msgs[0].expectsPayload)
		assert.True(t, info.msgs[0].expectsCert)
		// msg2: payload + cert
		assert.True(t, info.msgs[1].expectsPayload)
		assert.True(t, info.msgs[1].expectsCert)
	})

	t.Run("XX", func(t *testing.T) {
		registerTestXXInfo(t)
		info, err := subtypeInfoFor(header.HandshakeXXPSK0)
		require.NoError(t, err)
		assert.Equal(t, noise.HandshakeXX.Name, info.pattern.Name)
		assert.Equal(t, noise.HandshakeXX.Name+"+confirm", info.noisePattern().Name)
		assert.Len(t, info.noisePattern().Messages, 4)
		require.Len(t, info.msgs, 4)
		// msg1: payload only
		assert.True(t, info.msgs[0].expectsPayload)
		assert.False(t, info.msgs[0].expectsCert)
		// msg2: payload + cert
		assert.True(t, info.msgs[1].expectsPayload)
		assert.True(t, info.msgs[1].expectsCert)
		// msg3: cert only
		assert.False(t, info.msgs[2].expectsPayload)
		assert.True(t, info.msgs[2].expectsCert)
		// msg4: confirm
		assert.True(t, info.msgs[3].confirm)
	})

	t.Run("unknown subtype returns error", func(t *testing.T) {
		_, err := subtypeInfoFor(99)
		require.ErrorIs(t, err, ErrUnknownSubtype)
	})
}

func TestSubtypeInfoValidation(t *testing.T) {
	t.Run("odd-length pattern without confirm is refused", func(t *testing.T) {
		info := subtypeInfo{
			pattern: noise.HandshakeXX,
			msgs: []msgFlags{
				{expectsPayload: true},
				{expectsPayload: true, expectsCert: true},
				{expectsCert: true},
			},
		}
		require.Error(t, info.validate())
	})

	t.Run("confirm on non-final message is refused", func(t *testing.T) {
		info := subtypeInfo{
			pattern: noise.HandshakeIX,
			msgs: []msgFlags{
				{confirm: true},
				{expectsPayload: true, expectsCert: true},
			},
		}
		require.Error(t, info.validate())
	})

	t.Run("confirm on even-length Noise pattern is refused", func(t *testing.T) {
		info := subtypeInfo{
			pattern: noise.HandshakeIX,
			msgs: []msgFlags{
				{expectsPayload: true, expectsCert: true},
				{confirm: true},
			},
		}
		require.Error(t, info.validate())
	})

	t.Run("confirm with payload or cert is refused", func(t *testing.T) {
		info := subtypeInfo{
			pattern: noise.HandshakeXX,
			msgs: []msgFlags{
				{expectsPayload: true},
				{expectsPayload: true, expectsCert: true},
				{expectsCert: true},
				{expectsPayload: true, confirm: true},
			},
		}
		require.Error(t, info.validate())
	})

	t.Run("mismatched msgFlags length is refused", func(t *testing.T) {
		info := subtypeInfo{
			pattern: noise.HandshakeIX,
			msgs: []msgFlags{
				{expectsPayload: true, expectsCert: true},
				{expectsPayload: true, expectsCert: true},
				{},
				{},
			},
		}
		require.Error(t, info.validate())
	})
}

// registerTestXXInfo temporarily registers XX + confirm subtype info for testing.
func registerTestXXInfo(t *testing.T) {
	t.Helper()
	subtypeInfos[header.HandshakeXXPSK0] = subtypeInfo{
		pattern: noise.HandshakeXX,
		msgs: []msgFlags{
			{expectsPayload: true, expectsCert: false},
			{expectsPayload: true, expectsCert: true},
			{expectsPayload: false, expectsCert: true},
			{confirm: true},
		},
	}
	t.Cleanup(func() {
		delete(subtypeInfos, header.HandshakeXXPSK0)
	})
}

func TestCurveRequiresFragmentation(t *testing.T) {
	const big = cert.Curve(250)
	curveSuites[big] = curveSuite{fragmentationRequired: true}
	t.Cleanup(func() { delete(curveSuites, big) })

	assert.True(t, CurveRequiresFragmentation(big))
	assert.False(t, CurveRequiresFragmentation(cert.Curve_CURVE25519))
	assert.False(t, CurveRequiresFragmentation(cert.Curve_P256))
	assert.False(t, CurveRequiresFragmentation(cert.Curve(251)), "a curve this version does not know")
}
