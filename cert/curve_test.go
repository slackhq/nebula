package cert

import (
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// Every curve checks the public keys of its certificates: it takes the keys it makes and refuses ones of another size.
func TestCurvesCheckPublicKey(t *testing.T) {
	for c, ci := range curves {
		t.Run(c.String(), func(t *testing.T) {
			require.NotNil(t, ci.checkPublicKey)

			host, _, err := ci.generateKeypair()
			require.NoError(t, err)
			assert.True(t, ci.checkPublicKey(false, host))
			assert.False(t, ci.checkPublicKey(false, host[1:]))
			assert.False(t, ci.checkPublicKey(false, nil))

			ca, _, err := ci.generateSigningKeypair()
			require.NoError(t, err)
			assert.True(t, ci.checkPublicKey(true, ca))
			assert.False(t, ci.checkPublicKey(true, ca[1:]))
			assert.False(t, ci.checkPublicKey(true, nil))
		})
	}
}
