package cert

import (
	"os"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// TestHybridCAPoolBundle loads a bundle of an Ed25519_MLKEM768_MLDSA65 CA and a P-256 CA: a build with the hybrid curve
// keeps both, and one without it, which does not know the curve, keeps the P-256 one and says why it skipped the other.
func TestHybridCAPoolBundle(t *testing.T) {
	b, err := os.ReadFile("testdata/hybrid_and_p256_ca.txt")
	require.NoError(t, err)
	pool, err := NewCAPoolFromPEM(b)
	if Curve_Ed25519_MLKEM768_MLDSA65.Known() {
		require.NoError(t, err)
		assert.Len(t, pool.CAs, 2)
		return
	}
	require.ErrorIs(t, err, ErrUnknownCurve)
	require.Len(t, pool.CAs, 1)
	for _, ca := range pool.CAs {
		assert.Equal(t, Curve_P256, ca.Certificate.Curve())
	}
}
