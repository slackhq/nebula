//go:build e2e_testing

package e2e

import (
	"context"
	"testing"
	"time"

	"github.com/slackhq/nebula/cert"
	"github.com/slackhq/nebula/cert_test"
	"github.com/slackhq/nebula/commands"
	"github.com/slackhq/nebula/e2e/router"
	"github.com/slackhq/nebula/logging"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// TestDebugPing follows debug -ping from no tunnel, through the handshake, to the reply.
func TestDebugPing(t *testing.T) {
	ca, _, caKey, _ := cert_test.NewTestCaCert(cert.Version1, cert.Curve_CURVE25519, time.Now(), time.Now().Add(10*time.Minute), nil, nil, []string{})
	a, aNet, aUdp, _ := newSimpleServer(cert.Version1, ca, caKey, "a", "10.128.0.1/24", nil)
	b, bNet, bUdp, _ := newSimpleServer(cert.Version1, ca, caKey, "b", "10.128.0.2/24", nil)
	a.InjectLightHouseAddr(bNet[0].Addr(), bUdp)
	b.InjectLightHouseAddr(aNet[0].Addr(), aUdp)
	a.Start()
	b.Start()
	t.Cleanup(func() { a.Stop(); b.Stop() })
	r := router.NewR(t, a, b)
	defer r.RenderFlow()

	ping := func() (msgs []string) {
		cmd, err := a.Commands().Resolve(commands.Debug)
		require.NoError(t, err)

		done := make(chan struct{})
		go func() {
			defer close(done)
			res, err := commands.InvokeStream(context.Background(), commands.Request{
				Command: cmd,
				Params:  map[string]string{"ping": "true"},
				Args:    []string{bNet[0].Addr().String()},
			}, func(v any) error {
				msgs = append(msgs, v.(logging.Event).Msg)
				return nil
			})
			assert.NoError(t, err)
			assert.True(t, res.OK, res.Reason)
		}()

		for {
			select {
			case <-done:
				return msgs
			case p := <-a.GetUDPTxChan():
				b.InjectUDPPacket(p)
			case p := <-b.GetUDPTxChan():
				a.InjectUDPPacket(p)
			}
		}
	}

	msgs := ping()
	assert.Equal(t, []string{"No tunnel", "Sending test request"}, msgs[:2])
	assert.Subset(t, msgs, []string{"Handshake message sent", "Handshake message received"})
	assert.Equal(t, "Test reply received", msgs[len(msgs)-1])

	msgs = ping()
	assert.Equal(t, "Tunnel exists", msgs[0])
	assert.Equal(t, "Test reply received", msgs[len(msgs)-1])
}
