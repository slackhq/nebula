//go:build illumos && !e2e_testing

package overlay

import (
	"bytes"
	"log/slog"
	"net/netip"
	"strings"
	"testing"
	"unsafe"

	"github.com/slackhq/nebula/test"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"golang.org/x/sys/unix"
)

func decodeRouteHdr(t *testing.T, msg []byte) unix.RtMsghdr {
	t.Helper()
	require.GreaterOrEqual(t, len(msg), unix.SizeofRtMsghdr)
	var hdr unix.RtMsghdr
	copy(unsafe.Slice((*byte)(unsafe.Pointer(&hdr)), unix.SizeofRtMsghdr), msg)
	return hdr
}

func decodeSockaddr4(t *testing.T, b []byte) netip.Addr {
	t.Helper()
	require.GreaterOrEqual(t, len(b), unix.SizeofSockaddrInet4)
	var sa unix.RawSockaddrInet4
	copy(unsafe.Slice((*byte)(unsafe.Pointer(&sa)), unix.SizeofSockaddrInet4), b)
	require.Equal(t, uint16(unix.AF_INET), sa.Family)
	return netip.AddrFrom4(sa.Addr)
}

func decodeSockaddr6(t *testing.T, b []byte) netip.Addr {
	t.Helper()
	require.GreaterOrEqual(t, len(b), unix.SizeofSockaddrInet6)
	var sa unix.RawSockaddrInet6
	copy(unsafe.Slice((*byte)(unsafe.Pointer(&sa)), unix.SizeofSockaddrInet6), b)
	require.Equal(t, uint16(unix.AF_INET6), sa.Family)
	return netip.AddrFrom16(sa.Addr)
}

func decodeSockaddrDl(t *testing.T, b []byte) int {
	t.Helper()
	require.Len(t, b, unix.SizeofSockaddrDatalink, "RTA_IFP is the last sockaddr")
	var sa unix.RawSockaddrDatalink
	copy(unsafe.Slice((*byte)(unsafe.Pointer(&sa)), unix.SizeofSockaddrDatalink), b)
	require.Equal(t, uint16(unix.AF_LINK), sa.Family)
	return int(sa.Index)
}

func TestBuildRouteMsg_IPv4Network(t *testing.T) {
	// An unmasked prefix is masked, and the gateway is the local vpn address
	msg := buildRouteMsg(unix.RTM_ADD, 7, netip.MustParsePrefix("192.168.100.1/24"), netip.MustParseAddr("192.168.100.1"), 17, 0)

	require.Len(t, msg, unix.SizeofRtMsghdr+3*unix.SizeofSockaddrInet4+unix.SizeofSockaddrDatalink)
	hdr := decodeRouteHdr(t, msg)
	assert.Equal(t, uint16(len(msg)), hdr.Msglen)
	assert.Equal(t, uint8(unix.RTM_VERSION), hdr.Version)
	assert.Equal(t, uint8(unix.RTM_ADD), hdr.Type)
	assert.Equal(t, int32(7), hdr.Seq)
	assert.Equal(t, int32(unix.RTF_UP|unix.RTF_STATIC), hdr.Flags, "an interface route has RTF_GATEWAY clear")
	assert.Equal(t, int32(unix.RTA_DST|unix.RTA_GATEWAY|unix.RTA_NETMASK|unix.RTA_IFP), hdr.Addrs)
	assert.Zero(t, hdr.Inits, "no mtu was asked for")

	off := unix.SizeofRtMsghdr
	assert.Equal(t, netip.MustParseAddr("192.168.100.0"), decodeSockaddr4(t, msg[off:]))
	off += unix.SizeofSockaddrInet4
	assert.Equal(t, netip.MustParseAddr("192.168.100.1"), decodeSockaddr4(t, msg[off:]))
	off += unix.SizeofSockaddrInet4
	assert.Equal(t, netip.MustParseAddr("255.255.255.0"), decodeSockaddr4(t, msg[off:]))
	off += unix.SizeofSockaddrInet4
	assert.Equal(t, 17, decodeSockaddrDl(t, msg[off:]))
}

func TestBuildRouteMsg_IPv4Host(t *testing.T) {
	msg := buildRouteMsg(unix.RTM_DELETE, 1, netip.MustParsePrefix("10.1.2.3/32"), netip.MustParseAddr("192.168.100.1"), 17, 0)

	require.Len(t, msg, unix.SizeofRtMsghdr+2*unix.SizeofSockaddrInet4+unix.SizeofSockaddrDatalink, "a host route carries no netmask")
	hdr := decodeRouteHdr(t, msg)
	assert.Equal(t, uint8(unix.RTM_DELETE), hdr.Type)
	assert.Equal(t, int32(unix.RTF_UP|unix.RTF_STATIC|unix.RTF_HOST), hdr.Flags)
	assert.Equal(t, int32(unix.RTA_DST|unix.RTA_GATEWAY|unix.RTA_IFP), hdr.Addrs)
	assert.Equal(t, netip.MustParseAddr("10.1.2.3"), decodeSockaddr4(t, msg[unix.SizeofRtMsghdr:]))
	assert.Equal(t, 17, decodeSockaddrDl(t, msg[unix.SizeofRtMsghdr+2*unix.SizeofSockaddrInet4:]))
}

func TestBuildRouteMsg_IPv6WithMTU(t *testing.T) {
	msg := buildRouteMsg(unix.RTM_CHANGE, 2, netip.MustParsePrefix("fd00:200::1/64"), netip.MustParseAddr("fd00:200::1"), 4, 1280)

	require.Len(t, msg, unix.SizeofRtMsghdr+3*unix.SizeofSockaddrInet6+unix.SizeofSockaddrDatalink)
	hdr := decodeRouteHdr(t, msg)
	assert.Equal(t, uint16(len(msg)), hdr.Msglen)
	assert.Equal(t, uint8(unix.RTM_CHANGE), hdr.Type)
	assert.Equal(t, int32(unix.RTA_DST|unix.RTA_GATEWAY|unix.RTA_NETMASK|unix.RTA_IFP), hdr.Addrs)
	assert.Equal(t, uint32(unix.RTV_MTU), hdr.Inits)
	assert.Equal(t, uint32(1280), hdr.Rmx.Mtu)

	off := unix.SizeofRtMsghdr
	assert.Equal(t, netip.MustParseAddr("fd00:200::"), decodeSockaddr6(t, msg[off:]))
	off += unix.SizeofSockaddrInet6
	assert.Equal(t, netip.MustParseAddr("fd00:200::1"), decodeSockaddr6(t, msg[off:]))
	off += unix.SizeofSockaddrInet6
	assert.Equal(t, netip.MustParseAddr("ffff:ffff:ffff:ffff::"), decodeSockaddr6(t, msg[off:]))
	off += unix.SizeofSockaddrInet6
	assert.Equal(t, 4, decodeSockaddrDl(t, msg[off:]))
}

func TestRouteMTU(t *testing.T) {
	tn := &tun{MTU: 1300, mtuLimit: 1500}
	assert.Equal(t, 1300, tn.routeMTU(Route{}), "a route without an mtu takes tun.mtu")
	assert.Equal(t, 1400, tn.routeMTU(Route{MTU: 1400}))
	assert.Equal(t, 1500, tn.routeMTU(Route{MTU: 8800}), "held to what the driver allows")
}

func TestTunUnitFromName(t *testing.T) {
	l := test.NewLogger()
	for name, want := range map[string]int{
		"tun0":  0,
		"tun19": 19,
		// tun20 is past the driver's last unit, asking for it corrupts kernel memory
		"tun20":                   -1,
		"tun99999999999999999999": -1,
		"nebula1":                 -1,
		"tun":                     -1,
		"tun-1":                   -1,
		"utun3":                   -1,
	} {
		assert.Equal(t, want, tunUnitFromName(l, name), name)
	}
}

func TestNewPPARefusesUnitsTheDriverLacks(t *testing.T) {
	// Checked before the driver is asked, so no tun device is needed
	for _, unit := range []int{illumosTunUnits, illumosTunUnits + 1, -2} {
		_, err := newPPA(-1, unit)
		require.Error(t, err, unit)
	}
}

// The byte layouts written by hand must be the C structs x/sys describes.
func TestSockaddrLayout(t *testing.T) {
	a4 := netip.MustParseAddr("192.168.100.7")
	sa4 := unix.RawSockaddrInet4{Family: unix.AF_INET, Addr: a4.As4()}
	assert.Equal(t, unsafe.Slice((*byte)(unsafe.Pointer(&sa4)), unix.SizeofSockaddrInet4), appendSockaddr(nil, a4))

	a6 := netip.MustParseAddr("fd00:100::7")
	sa6 := unix.RawSockaddrInet6{Family: unix.AF_INET6, Addr: a6.As16()}
	assert.Equal(t, unsafe.Slice((*byte)(unsafe.Pointer(&sa6)), unix.SizeofSockaddrInet6), appendSockaddr(nil, a6))

	assert.Equal(t, []byte{1, 2, 3}, appendSockaddr([]byte{1, 2, 3}, a4)[:3], "appends")
}

func TestLifreqAccessors(t *testing.T) {
	var l unix.Lifreq
	setLifrFlags(&l, unix.IFF_UP|unix.IFF_IPV6)
	assert.Equal(t, uint64(unix.IFF_UP|unix.IFF_IPV6), *(*uint64)(unsafe.Pointer(&l.Lifru[0])))
	assert.Equal(t, uint64(unix.IFF_UP|unix.IFF_IPV6), lifrFlags(&l))

	l = unix.Lifreq{}
	setLifrInt(&l, 1300)
	assert.Equal(t, int32(1300), *(*int32)(unsafe.Pointer(&l.Lifru[0])))
	assert.Equal(t, 1300, lifrInt(&l))
	*(*int32)(unsafe.Pointer(&l.Lifru[0])) = -1
	assert.Equal(t, -1, lifrInt(&l), "an int, not a uint")

	l = unix.Lifreq{}
	setLifrPPA(&l, 7)
	assert.Equal(t, uint32(7), *(*uint32)(unsafe.Pointer(&l.Lifru1[0])))

	l = unix.Lifreq{}
	setLifrAddr(&l, netip.MustParseAddr("10.1.2.3"))
	sa := (*unix.RawSockaddrInet4)(unsafe.Pointer(&l.Lifru[0]))
	assert.Equal(t, uint16(unix.AF_INET), sa.Family)
	assert.Equal(t, [4]byte{10, 1, 2, 3}, sa.Addr)
}

func TestCheckMinMTU(t *testing.T) {
	v4 := []netip.Prefix{netip.MustParsePrefix("10.0.0.1/24")}
	v6 := []netip.Prefix{netip.MustParsePrefix("10.0.0.1/24"), netip.MustParsePrefix("fd00::1/64")}
	for _, tc := range []struct {
		mtu  int
		nets []netip.Prefix
		ok   bool
	}{
		{1300, v4, true}, {68, v4, true}, {67, v4, false}, {0, v4, false}, {-1, v4, false},
		{1300, v6, true}, {1280, v6, true}, {1279, v6, false}, {1200, v6, false},
	} {
		err := checkMinMTU(tc.mtu, tc.nets)
		assert.Equal(t, tc.ok, err == nil, "mtu %d, networks %v: %v", tc.mtu, tc.nets, err)
	}
}

// A packet the driver would refuse is dropped before any syscall, and warned about once
// per oversizedWarnEvery however many follow.
func TestWriteDropsOversized(t *testing.T) {
	var buf bytes.Buffer
	tn := &tun{l: slog.New(slog.NewTextHandler(&buf, nil))}

	for range 3 {
		n, err := tn.Write(make([]byte, illumosTunMaxMsg+1))
		require.NoError(t, err)
		assert.Equal(t, illumosTunMaxMsg+1, n)
	}
	assert.Equal(t, uint64(3), tn.oversized.Load())
	assert.Equal(t, 1, strings.Count(buf.String(), "Dropped packets larger"), buf.String())

	// Once the interval has passed, the next drop warns again, with the running count
	tn.oversizedWarned.Add(-int64(oversizedWarnEvery))
	_, err := tn.Write(make([]byte, illumosTunMaxMsg+1))
	require.NoError(t, err)
	assert.Equal(t, 2, strings.Count(buf.String(), "Dropped packets larger"), buf.String())
	assert.Contains(t, buf.String(), "dropped=4")
}
