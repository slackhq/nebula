//go:build illumos && !e2e_testing

package udp

import (
	"bytes"
	"fmt"
	"log/slog"
	"net/netip"
	"strings"
	"testing"

	"github.com/slackhq/nebula/config"
	"github.com/stretchr/testify/require"
	"golang.org/x/sys/unix"
)

func sockBuf(t *testing.T, u *GenericConn, opt int) int {
	t.Helper()
	rc, err := u.SyscallConn()
	require.NoError(t, err)
	var size int
	var getErr error
	require.NoError(t, rc.Control(func(fd uintptr) {
		size, getErr = unix.GetsockoptInt(int(fd), unix.SOL_SOCKET, opt)
	}))
	require.NoError(t, getErr)
	return size
}

func TestReloadBuffers(t *testing.T) {
	var buf bytes.Buffer
	l := slog.New(slog.NewTextHandler(&buf, nil))

	c, err := NewListener(l, Settings{Listen: netip.MustParseAddrPort("127.0.0.1:0")})
	require.NoError(t, err)
	u := c.(*GenericConn)
	defer u.Close()

	for _, tc := range []struct {
		name    string
		size    int
		limited bool
	}{
		{"fits", 256 * 1024, false},
		// Far above any max_buf the test host would have
		{"halved until it fits", 1 << 30, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			cfg := config.NewC(l)
			require.NoError(t, cfg.LoadString(fmt.Sprintf("listen:\n  read_buffer: %d\n  write_buffer: %d\n", tc.size, tc.size)))
			buf.Reset()
			u.ReloadConfig(cfg, nil)
			out := buf.String()
			require.NotContains(t, out, "level=ERROR", out)

			for _, opt := range []int{unix.SO_RCVBUF, unix.SO_SNDBUF} {
				got := sockBuf(t, u, opt)
				if tc.limited {
					require.Less(t, got, tc.size)
					require.GreaterOrEqual(t, got, minSocketBuffer)
				} else {
					require.GreaterOrEqual(t, got, tc.size)
				}
			}
			require.Equal(t, tc.limited, strings.Contains(out, "was limited by the system"), out)
		})
	}
}

func TestListenNetwork(t *testing.T) {
	for in, want := range map[string]string{
		"0.0.0.0":          "udp4",
		"192.0.2.1":        "udp4",
		"::":               "udp",
		"fd00::1":          "udp",
		"::ffff:192.0.2.1": "udp",
	} {
		require.Equal(t, want, listenNetwork(netip.MustParseAddr(in)), in)
	}
}

// An IPv4 listen.host must give an IPv4 socket, as on linux, so nebula neither listens on
// IPv6 nor tries peers' IPv6 addresses.
func TestNewListenerIPv4Socket(t *testing.T) {
	l := slog.New(slog.NewTextHandler(&bytes.Buffer{}, nil))
	c, err := NewListener(l, Settings{Listen: netip.MustParseAddrPort("0.0.0.0:0")})
	require.NoError(t, err)
	defer c.Close()

	// A dual-stack socket would report :: here
	la, err := c.LocalAddr()
	require.NoError(t, err)
	require.True(t, la.Addr().Is4(), "local address %v", la)
	require.True(t, c.IPv4Only())
}
