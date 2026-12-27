//go:build illumos && !e2e_testing
// +build illumos,!e2e_testing

package udp

// illumos support is implemented in udp_generic, besides NewListener, NewListenConfig and Rebind.

import (
	"errors"
	"log/slog"
	"net"
	"net/netip"
	"syscall"

	"github.com/slackhq/nebula/config"
	"golang.org/x/sys/unix"
)

// minSocketBuffer is as far as a socket buffer is lowered to fit under the system's limit.
const minSocketBuffer = 64 * 1024

func init() {
	reloadSocketBuffers = reloadBuffers
}

func NewListener(l *slog.Logger, s Settings) (Conn, error) {
	return newGenericListener(l, s, listenNetwork(s.Listen.Addr()))
}

// listenNetwork picks the socket family the way linux does: an IPv4 listen.host gets an
// IPv4 socket. Asked for "udp" on 0.0.0.0, Go opens a dual-stack [::] socket wherever
// IPv4-mapped addresses work, illumos included, so nebula would also listen on IPv6 and
// try peers' IPv6 addresses from hosts that have no IPv6 route. An IPv6 address, :: among
// them, keeps "udp", which listens on both families for ::.
func listenNetwork(a netip.Addr) string {
	if a.Is4() {
		return "udp4"
	}
	return "udp"
}

// NewListenConfig returns a plain listen config. SO_REUSEPORT load balancing across
// several sockets is not relied on here, so more than one listen routine is refused.
func NewListenConfig(multi bool) net.ListenConfig {
	if multi {
		return net.ListenConfig{
			Control: func(network, address string, c syscall.RawConn) error {
				return errors.New("multiple listen routines are not supported on illumos, set routines: 1")
			},
		}
	}
	return net.ListenConfig{}
}

func (u *GenericConn) Rebind() error {
	return nil
}

// reloadBuffers sets the socket buffers listen.read_buffer and listen.write_buffer ask for.
// illumos refuses a size above the udp max_buf property (2MiB unless changed) with ENOBUFS
// rather than capping it, so the size is halved until it fits, with a warning. The
// default receive buffer, the udp recv_buf property, is small enough to drop packets
// at high rates.
func reloadBuffers(u *GenericConn, c *config.C, r *config.Reload) {
	for _, b := range []struct {
		key string
		set func(int) error
	}{
		{"listen.read_buffer", u.SetReadBuffer},
		{"listen.write_buffer", u.SetWriteBuffer},
	} {
		want := c.GetInt(b.key, 0)
		if want <= 0 {
			continue
		}
		size := want
		err := b.set(size)
		for errors.Is(err, unix.ENOBUFS) && size/2 >= minSocketBuffer {
			size /= 2
			err = b.set(size)
		}
		switch {
		case err != nil:
			u.l.Error("Failed to set "+b.key, "error", err, "size", size)
			r.Failed()
		case size < want:
			u.l.Warn(b.key+" was limited by the system", "requested", want, "size", size,
				"hint", "raise the limit with ipadm set-prop -p max_buf=<bytes> udp")
		default:
			u.l.Info(b.key+" was set", "size", size)
		}
	}
}
