package cert

import (
	"os"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// TestHybridCAPoolBundle loads a bundle of an Ed25519_MLKEM768_MLDSA65 CA and a P-256 CA.
func TestHybridCAPoolBundle(t *testing.T) {
	b, err := os.ReadFile("testdata/hybrid_and_p256_ca.txt")
	require.NoError(t, err)
	pool, err := NewCAPoolFromPEM(b)
	require.NoError(t, err)
	assert.Len(t, pool.CAs, 2)
}
