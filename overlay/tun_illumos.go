//go:build illumos && !e2e_testing

package overlay

// illumos tun support, on top of the STREAMS based tuntap driver (/dev/tun), which
// OmniOS, OpenIndiana and SmartOS ship or package.
//
// Plumbing follows what ifconfig(8), OpenVPN, tinc and the illumos wireguard-go port do:
//
//  1. open /dev/tun and ask it for a PPA (unit number) with I_STR/TUNNEWPPA;
//     this fd is the one packets are read from and written to
//  2. for each address family in use, open /dev/tun again, push the "ip" module onto
//     it and name it tunN for that family (IF_UNITSEL for IPv4, SIOCSLIFNAME with
//     IFF_IPV6 for IPv6)
//  3. I_LINK that stream under an IP mux of the family (/dev/udp, /dev/udp6) and record
//     the mux id on the interface with SIOCSLIFMUXID. The link is not persistent: it
//     lasts as long as the mux fd, which nebula keeps open, so the kernel unplumbs the
//     interface whenever nebula exits, a kill -9 or a crash included. ifconfig(8), which
//     exits right after plumbing, uses a persistent I_PLINK instead
//  4. on Close, I_UNLINK the mux ids and close the mux fds, which unplumbs the interface
//
// In tun mode the driver hands over bare IP packets of both families, one per STREAMS
// message, without the 4 byte address family header the BSDs use, so packets are moved
// with getmsg/putmsg on the stream from step 1.
//
// Addresses, netmasks, the MTU and the UP flag are set with the SIOC*LIF* ioctls, and
// routes with routing socket messages, the same interfaces ifconfig(8) and route(8) use.
// Every routing message names the interface (RTA_IFP), so the kernel only ever adds,
// changes or deletes routes on it: a route another interface has for the same prefix is
// left as it is.
// As on Linux, the interface MTU is the largest of tun.mtu and every route MTU, and each
// route nebula installs carries its own MTU (tun.mtu unless the route sets one), so
// tun.routes and unsafe_routes MTUs take effect in both directions.
// The first vpn network of each family goes on tunN itself; any further ones get a
// logical interface each (tunN:1, tunN:2, ...), which is how illumos carries more than
// one address of a family on an interface.

import (
	"encoding/binary"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"net/netip"
	"os"
	"regexp"
	"strconv"
	"sync"
	"sync/atomic"
	"syscall"
	"unsafe"

	"github.com/gaissmai/bart"
	"github.com/slackhq/nebula/config"
	"github.com/slackhq/nebula/overlay/tio"
	"github.com/slackhq/nebula/routing"
	"github.com/slackhq/nebula/util"
	"golang.org/x/sys/unix"
)

const (
	illumosTunDev = "/dev/tun"
	illumosIPMux  = "/dev/udp"
	illumosIP6Mux = "/dev/udp6"
)

// illumosTunUnits is how many units the tuntap driver has, TUNMAXPPA in its if_tun.h.
// Units are shared by every zone on the host. The driver's own range check lets unit
// TUNMAXPPA through and then writes past the end of its unit table, so nebula must
// never ask for a unit at or above this, whatever tun.dev says.
const illumosTunUnits = 20

var illumosTunNameRE = regexp.MustCompile(`^tun([0-9]+)$`)

type tun struct {
	Device      string
	vpnNetworks []netip.Prefix
	MTU         int // tun.mtu, the MTU of routes that do not set one
	maxMTU      int // the interface MTU: the largest of MTU and every route MTU
	mtuLimit    int // the largest MTU the driver allows the interface, see readMTULimit
	Routes      atomic.Pointer[[]Route]
	routeTree   atomic.Pointer[bart.Table[routing.Gateways]]
	l           *slog.Logger

	f   *os.File // the packet stream from step 1
	ip4 ipLink   // the IPv4 side of the interface, if any vpn network is IPv4
	ip6 ipLink   // the IPv6 side of the interface, if any vpn network is IPv6
	seq atomic.Int32

	// mu serialises what changes the interface and the routing table: Activate, the
	// system half of a reload, and Close, which can each run on their own goroutine.
	// It guards maxMTU, active and the ipLinks once plumb has returned.
	mu sync.Mutex
	// active is set once Activate has configured the interface, and cleared by Close.
	// A reload before then only updates what Activate is about to apply.
	active bool

	closeOnce sync.Once
	closeErr  error
}

func newTunFromFd(_ *config.C, _ *slog.Logger, _ int, _ []netip.Prefix) (*tun, error) {
	return nil, fmt.Errorf("newTunFromFd not supported in illumos")
}

func newTun(c *config.C, l *slog.Logger, vpnNetworks []netip.Prefix, _ bool) (*tun, error) {
	want := -1
	if name := c.GetString("tun.dev", ""); name != "" {
		want = tunUnitFromName(l, name)
	}

	t := &tun{
		vpnNetworks: vpnNetworks,
		MTU:         getMTU(l, c),
		l:           l,
		ip4:         notPlumbed,
		ip6:         notPlumbed,
	}

	if err := t.plumb(want); err != nil {
		return nil, err
	}
	if t.MTU > t.mtuLimit {
		l.Warn("tun.mtu is above the largest the tun driver allows, using that instead",
			"mtu", t.MTU, "limit", t.mtuLimit)
		t.MTU = t.mtuLimit
	}

	if err := t.reload(c, true, nil); err != nil {
		_ = t.Close()
		return nil, err
	}

	c.RegisterReloadCallback(func(c *config.C, r *config.Reload) {
		r.RestartRequiredIfChanged("tun.mtu", "tun.dev")
		if err := t.reload(c, false, r); err != nil {
			util.LogWithContextIfNeeded("failed to reload tun device", err, t.l)
			r.Failed()
		}
	})

	return t, nil
}

// tunUnitFromName returns the unit tun.dev asks for, or -1 for the first free one when
// the name is not one the driver can give out.
func tunUnitFromName(l *slog.Logger, name string) int {
	m := illumosTunNameRE.FindStringSubmatch(name)
	if m == nil {
		l.Warn("interface name must be tun0 to tun19 on illumos, using the first free unit", "name", name)
		return -1
	}
	unit, err := strconv.Atoi(m[1])
	if err != nil || unit >= illumosTunUnits {
		l.Warn("interface name must be tun0 to tun19 on illumos, using the first free unit", "name", name)
		return -1
	}
	return unit
}

// ipLink is one address family's stream of the interface, linked under that family's IP mux.
// The zero value is not "not plumbed": muxFd 0 is a real descriptor, so every ipLink
// that is not linked is made as notPlumbed.
type ipLink struct {
	muxFd int // -1 when the family is not plumbed
	muxID int
	index int // the interface index, which routing messages name the interface by
}

var notPlumbed = ipLink{muxFd: -1}

func (l *ipLink) plumbed() bool { return l.muxFd >= 0 }

// plumb opens the tun device and links it into IP for every family in vpnNetworks, see
// the top of the file. want is the unit to ask for, or -1 for the first free one.
func (t *tun) plumb(want int) (err error) {
	tunFd, err := unix.Open(illumosTunDev, unix.O_RDWR|unix.O_CLOEXEC, 0)
	if err != nil {
		return fmt.Errorf("could not open %s, is the tuntap driver installed? %w", illumosTunDev, err)
	}
	defer func() {
		if err != nil {
			t.unplumb()
			_ = unix.Close(tunFd)
		}
	}()

	ppa, err := newPPA(tunFd, want)
	if want >= 0 && errors.Is(err, unix.EEXIST) {
		// Units are shared by every zone on the host, so tunN may well be taken by
		// another zone or the global zone. Like darwin, a name that can't be had is
		// not worth refusing to start over.
		t.l.Warn("requested tun unit is in use, possibly by another zone; using the first free one",
			"requested", fmt.Sprintf("tun%d", want))
		ppa, err = newPPA(tunFd, -1)
	}
	if err != nil {
		return err
	}
	t.Device = fmt.Sprintf("tun%d", ppa)

	// In both families, whichever this config uses, so nothing of an old interface lingers
	for _, f := range []struct{ muxDev, family string }{{illumosIPMux, "IPv4"}, {illumosIP6Mux, "IPv6"}} {
		if err = removeStaleIf(t.l, f.muxDev, t.Device, f.family); err != nil {
			return err
		}
	}

	var want4, want6 bool
	for _, n := range t.vpnNetworks {
		want4 = want4 || n.Addr().Is4()
		want6 = want6 || n.Addr().Is6()
	}
	if want4 {
		if t.ip4, err = plumbFamily(t.Device, ppa, false); err != nil {
			return err
		}
	}
	if want6 {
		if t.ip6, err = plumbFamily(t.Device, ppa, true); err != nil {
			return err
		}
	}

	for _, v6 := range []bool{false, true} {
		if link := t.link(v6); link.plumbed() {
			if link.index, err = lifGetInt(v6, t.Device, unix.SIOCGLIFINDEX); err != nil {
				return fmt.Errorf("could not read the %s interface index of %s: %w", familyName(v6), t.Device, err)
			}
		}
	}
	if t.mtuLimit, err = t.readMTULimit(); err != nil {
		return err
	}

	// Non blocking, so the fd goes through the runtime poller (event ports) and
	// Close can wake a reader parked in Read.
	if err = unix.SetNonblock(tunFd, true); err != nil {
		return fmt.Errorf("could not set %s non blocking: %w", t.Device, err)
	}

	t.f = os.NewFile(uintptr(tunFd), illumosTunDev)
	t.l.Info("Plumbed tun interface", "interface", t.Device, "ipv4", want4, "ipv6", want6, "mtuLimit", t.mtuLimit)
	return nil
}

// plumbFamily links a new stream for unit ppa of the tun driver under the IP mux of one
// address family, which brings the interface name into existence for that family.
func plumbFamily(name string, ppa int, v6 bool) (_ ipLink, err error) {
	family, muxDev := "IPv4", illumosIPMux
	if v6 {
		family, muxDev = "IPv6", illumosIP6Mux
	}

	muxFd, err := unix.Open(muxDev, unix.O_RDWR|unix.O_CLOEXEC, 0)
	if err != nil {
		return notPlumbed, fmt.Errorf("could not open %s: %w", muxDev, err)
	}
	defer func() {
		if err != nil {
			_ = unix.Close(muxFd)
		}
	}()

	ifFd, err := unix.Open(illumosTunDev, unix.O_RDWR|unix.O_CLOEXEC, 0)
	if err != nil {
		return notPlumbed, fmt.Errorf("could not open %s for %s: %w", illumosTunDev, family, err)
	}
	// Once linked the stream belongs to the mux, closing this fd does not undo the link
	defer unix.Close(ifFd)

	if err = unix.IoctlSetString(ifFd, unix.I_PUSH, "ip"); err != nil {
		return notPlumbed, fmt.Errorf("could not push the ip module onto %s for %s: %w", name, family, err)
	}

	if !v6 {
		// IPv4 is what IF_UNITSEL selects; OpenVPN plumbs its tun interfaces this way.
		if err = unix.IoctlSetPointerInt(ifFd, unix.IF_UNITSEL, ppa); err != nil {
			return notPlumbed, fmt.Errorf("could not select unit %d: %w", ppa, err)
		}
	} else {
		// IPv6 has to be named explicitly, the way ifconfig(8) plumbs any interface:
		// keep the flags the driver reports, but a stream that has no name yet reports
		// itself as IPv4, so swap that for IFF_IPV6 (and drop IFF_BROADCAST, which IPv6
		// has no use for). The kernel refuses a name with both families set.
		var lifr unix.Lifreq
		if err = unix.IoctlLifreq(ifFd, unix.SIOCGLIFFLAGS, &lifr); err != nil {
			return notPlumbed, fmt.Errorf("could not read the flags of the new %s stream: %w", family, err)
		}
		flags := (lifrFlags(&lifr) | unix.IFF_IPV6) &^ (unix.IFF_IPV4 | unix.IFF_BROADCAST)
		lifr = unix.Lifreq{}
		if err = lifr.SetName(name); err != nil {
			return notPlumbed, err
		}
		setLifrPPA(&lifr, ppa)
		setLifrFlags(&lifr, flags)
		if err = unix.IoctlLifreq(ifFd, unix.SIOCSLIFNAME, &lifr); err != nil {
			return notPlumbed, fmt.Errorf("could not name %s for IPv6: %w", name, err)
		}
	}

	var lifr unix.Lifreq
	if err = lifr.SetName(name); err != nil {
		return notPlumbed, err
	}

	// Not I_PLINK: the link has to go away with muxFd, see the top of this file
	muxID, err := unix.IoctlSetIntRetInt(muxFd, unix.I_LINK, ifFd)
	if err != nil {
		return notPlumbed, fmt.Errorf("could not link %s into %s: %w", name, family, err)
	}

	setLifrInt(&lifr, 0, muxID) // lifr_ip_muxid
	if err = unix.IoctlLifreq(muxFd, unix.SIOCSLIFMUXID, &lifr); err != nil {
		// Closing muxFd on the way out undoes the link
		return notPlumbed, fmt.Errorf("could not set the %s mux id of %s: %w", family, name, err)
	}

	return ipLink{muxFd: muxFd, muxID: muxID}, nil
}

// removeStaleIf unplumbs an interface called name that is left over in one family, and
// that keeps the unit from being named again. nebula's own links go away with the
// process, but a persistent link does not: one made by `ifconfig tunN plumb`, or by a
// nebula from before it switched to I_LINK that died without running Close. The caller
// has just been given this unit by the tun driver, so nothing holds it there anymore:
// whatever still carries its name is stale. This is what ifconfig(8) unplumb does.
func removeStaleIf(l *slog.Logger, muxDev, name, family string) error {
	muxFd, err := unix.Open(muxDev, unix.O_RDWR|unix.O_CLOEXEC, 0)
	if err != nil {
		return fmt.Errorf("could not open %s: %w", muxDev, err)
	}
	defer unix.Close(muxFd)

	var lifr unix.Lifreq
	if err := lifr.SetName(name); err != nil {
		return err
	}
	err = unix.IoctlLifreq(muxFd, unix.SIOCGLIFMUXID, &lifr)
	if errors.Is(err, unix.ENXIO) {
		return nil // nothing left over, the usual case
	}
	if err != nil {
		return fmt.Errorf("could not check for a stale %s %s interface: %w", family, name, err)
	}

	// lif_muxid[0] is the ip stream, lif_muxid[1] an arp stream, if there is one
	ipMuxID, arpMuxID := lifrInt(&lifr, 0), lifrInt(&lifr, 1)
	l.Warn("removing a stale interface, left by ifconfig or an older nebula that did not shut down cleanly",
		"interface", name, "family", family)
	// Failing here stops nebula rather than moving on to another unit: the driver has
	// only illumosTunUnits of them, and every start would strand one more.
	fail := func(err error) error {
		cmd := "ifconfig " + name + " unplumb"
		if family == "IPv6" {
			cmd = "ifconfig " + name + " inet6 unplumb"
		}
		return fmt.Errorf("could not remove the stale %s %s interface, remove it with `%s`: %w", family, name, cmd, err)
	}
	if arpMuxID > 0 {
		if _, err := unix.IoctlSetIntRetInt(muxFd, unix.I_PUNLINK, arpMuxID); err != nil {
			return fail(err)
		}
	}
	if _, err := unix.IoctlSetIntRetInt(muxFd, unix.I_PUNLINK, ipMuxID); err != nil {
		return fail(err)
	}
	return nil
}

// unplumb removes the interface from every family it was linked into. Logical
// interfaces, addresses and the routes through the interface go with it. Closing the
// mux fd alone would do the same; the explicit unlink is there to report a failure.
func (t *tun) unplumb() error {
	var errs []error
	for _, link := range []*ipLink{&t.ip6, &t.ip4} {
		if !link.plumbed() {
			continue
		}
		if _, err := unix.IoctlSetIntRetInt(link.muxFd, unix.I_UNLINK, link.muxID); err != nil {
			errs = append(errs, fmt.Errorf("could not unplumb %s: %w", t.Device, err))
		}
		_ = unix.Close(link.muxFd)
		link.muxFd = -1
	}
	return errors.Join(errs...)
}

// newPPA asks the tun driver for unit want, or for the first free unit when want is -1.
// The driver picks the free unit itself; nebula never walks the units, as asking for
// one past the driver's last corrupts kernel memory, see illumosTunUnits.
func newPPA(fd int, want int) (int, error) {
	if want < -1 || want >= illumosTunUnits {
		return -1, fmt.Errorf("tun%d is not a unit the tun driver has", want)
	}

	n := int32(want)
	s := unix.Strioctl{
		Cmd: unix.TUNNEWPPA,
		Len: int32(unsafe.Sizeof(n)),
		Dp:  (*int8)(unsafe.Pointer(&n)),
	}
	ppa, err := unix.IoctlSetStrioctlRetInt(fd, unix.I_STR, &s)
	switch {
	case err == nil:
		return ppa, nil
	case want >= 0:
		return -1, fmt.Errorf("could not allocate tun%d: %w", want, err)
	case errors.Is(err, unix.ENOMEM):
		// The driver's answer when every unit is taken
		return -1, fmt.Errorf("could not allocate a tun unit: all %d are in use on this host, in any zone", illumosTunUnits)
	default:
		return -1, fmt.Errorf("could not allocate a tun unit: %w", err)
	}
}

func (t *tun) Close() error {
	t.closeOnce.Do(func() {
		var errs []error
		t.mu.Lock()
		t.active = false
		if err := t.unplumb(); err != nil {
			errs = append(errs, err)
		}
		t.mu.Unlock()
		if t.f != nil {
			if err := t.f.Close(); err != nil {
				errs = append(errs, fmt.Errorf("error closing tun file: %w", err))
			}
		}
		t.closeErr = errors.Join(errs...)
	})
	return t.closeErr
}

// Read pulls one IP packet, one STREAMS message, off the tun device.
//
// getmsg is given no control buffer: tuntap passes only M_DATA messages up the control
// stream, each one packet, which IP keeps within the interface MTU, so every message is
// a data part that fits to. A message with no data part would make x/sys's Getmsg
// slice to -1 and panic, and one with a control part would stay at the head of the
// queue; neither comes from this driver.
func (t *tun) Read(to []byte) (int, error) {
	rc, err := t.f.SyscallConn()
	if err != nil {
		return 0, err
	}

	var n int
	var callErr error
	err = rc.Read(func(fd uintptr) bool {
		_, data, _, e := unix.Getmsg(int(fd), nil, to)
		if errno, ok := e.(syscall.Errno); ok && errno.Temporary() {
			return false
		}
		callErr = e
		n = len(data)
		return true
	})
	if err != nil {
		return 0, err
	}
	if callErr != nil {
		return 0, callErr
	}
	return n, nil
}

// Write pushes one IP packet onto the tun device, as one STREAMS message. tuntap takes
// at most 2048 bytes in a message (its mi_maxpsz), so putmsg refuses anything larger
// with ERANGE.
func (t *tun) Write(from []byte) (int, error) {
	if len(from) == 0 {
		// tuntap reads the IP version from the first byte without checking the length
		return 0, syscall.EIO
	}

	rc, err := t.f.SyscallConn()
	if err != nil {
		return 0, err
	}

	var callErr error
	err = rc.Write(func(fd uintptr) bool {
		e := unix.Putmsg(int(fd), nil, from, 0)
		if errno, ok := e.(syscall.Errno); ok && errno.Temporary() {
			return false
		}
		callErr = e
		return true
	})
	if err != nil {
		return 0, err
	}
	if callErr != nil {
		return 0, callErr
	}
	return len(from), nil
}

func (t *tun) Activate() error {
	if err := t.checkOverlap(); err != nil {
		return err
	}

	t.mu.Lock()
	defer t.mu.Unlock()

	// One socket per family in use; the SIOC*LIF* ioctls act on the family it is of
	socks := map[bool]int{}
	defer func() {
		for _, sock := range socks {
			_ = unix.Close(sock)
		}
	}()

	for _, cidr := range t.vpnNetworks {
		v6 := cidr.Addr().Is6()
		sock, seen := socks[v6]
		if !seen {
			var err error
			if sock, err = familySocket(v6); err != nil {
				return err
			}
			socks[v6] = sock
		}

		// The first network of a family goes on the interface itself, every further one
		// gets a logical interface of its own.
		name := t.Device
		if seen {
			var err error
			if name, err = addLogicalIf(sock, t.Device); err != nil {
				return fmt.Errorf("failed to add a logical interface for %v: %w", cidr, err)
			}
		}

		if err := configureIf(sock, name, cidr); err != nil {
			return fmt.Errorf("failed to configure %s for %v: %w", name, cidr, err)
		}

		t.l.Info("Configured vpn network", "interface", name, "network", cidr)
	}

	if err := t.setMTU(t.maxMTU); err != nil {
		return err
	}

	// Routes go in once the interface MTU is set, as the kernel holds route MTUs to it
	for _, cidr := range t.vpnNetworks {
		if err := t.addRoute(cidr.Masked(), cidr.Addr(), t.MTU); err != nil {
			return fmt.Errorf("failed to set route for vpn network %v: %w", cidr, err)
		}
	}

	if err := t.addRoutes(false, nil); err != nil {
		return err
	}
	t.active = true
	return nil
}

// setMTU sets the MTU of the interface for every family it is plumbed for. Logical
// interfaces share it.
func (t *tun) setMTU(mtu int) error {
	for _, v6 := range []bool{false, true} {
		if !t.link(v6).plumbed() {
			continue
		}
		sock, err := familySocket(v6)
		if err != nil {
			return err
		}
		var lifr unix.Lifreq
		err = lifr.SetName(t.Device)
		if err == nil {
			setLifrInt(&lifr, 0, mtu) // lifr_mtu
			err = unix.IoctlLifreq(sock, unix.SIOCSLIFMTU, &lifr)
		}
		_ = unix.Close(sock)
		if err != nil {
			return fmt.Errorf("could not set the %s mtu of %s to %d: %w", familyName(v6), t.Device, mtu, err)
		}
	}
	return nil
}

// readMTULimit returns the largest MTU the interface can be given. A freshly plumbed
// interface starts out at it: IP takes it from the driver's dl_max_sdu, which tuntap
// fixes at 1500, and refuses a larger MTU with EINVAL. Both families get the same.
func (t *tun) readMTULimit() (int, error) {
	limit := 0
	for _, v6 := range []bool{false, true} {
		if !t.link(v6).plumbed() {
			continue
		}
		mtu, err := lifGetInt(v6, t.Device, unix.SIOCGLIFMTU)
		if err != nil {
			return 0, fmt.Errorf("could not read the %s mtu of %s: %w", familyName(v6), t.Device, err)
		}
		if limit == 0 || mtu < limit {
			limit = mtu
		}
	}
	if limit <= 0 {
		return 0, fmt.Errorf("%s reports no usable mtu", t.Device)
	}
	return limit, nil
}

// lifGetInt runs a SIOCGLIF* ioctl that answers with an int at the start of lifr_lifru,
// lifr_mtu or lifr_index, for the interface name in one family.
func lifGetInt(v6 bool, name string, req int) (int, error) {
	sock, err := familySocket(v6)
	if err != nil {
		return 0, err
	}
	defer unix.Close(sock)

	var lifr unix.Lifreq
	if err := lifr.SetName(name); err != nil {
		return 0, err
	}
	if err := unix.IoctlLifreq(sock, req, &lifr); err != nil {
		return 0, err
	}
	return lifrInt(&lifr, 0), nil
}

// link returns the stream of the interface for one address family.
func (t *tun) link(v6 bool) *ipLink {
	if v6 {
		return &t.ip6
	}
	return &t.ip4
}

func familyName(v6 bool) string {
	if v6 {
		return "IPv6"
	}
	return "IPv4"
}

// familySocket opens the datagram socket the SIOC*LIF* ioctls of a family go through.
func familySocket(v6 bool) (int, error) {
	af := unix.AF_INET
	if v6 {
		af = unix.AF_INET6
	}
	sock, err := unix.Socket(af, unix.SOCK_DGRAM|unix.SOCK_CLOEXEC, 0)
	if err != nil {
		return -1, fmt.Errorf("could not open an %s socket: %w", familyName(v6), err)
	}
	return sock, nil
}

// configureIf gives the (possibly logical) interface name the address of cidr, as a point
// to point link whose far end is this host itself, and brings it up; addRoute then sends
// the whole network through it. This is the "topology subnet" setup OpenVPN uses.
func configureIf(sock int, name string, cidr netip.Prefix) error {
	steps := []struct {
		what string
		req  int
		set  func(*unix.Lifreq)
	}{
		{"address", unix.SIOCSLIFADDR, func(l *unix.Lifreq) { setLifrAddr(l, cidr.Addr()) }},
		{"destination", unix.SIOCSLIFDSTADDR, func(l *unix.Lifreq) { setLifrAddr(l, cidr.Addr()) }},
		{"netmask", unix.SIOCSLIFNETMASK, func(l *unix.Lifreq) { setLifrAddr(l, prefixToMask(cidr)) }},
	}

	for _, step := range steps {
		var lifr unix.Lifreq
		if err := lifr.SetName(name); err != nil {
			return err
		}
		step.set(&lifr)
		if err := unix.IoctlLifreq(sock, step.req, &lifr); err != nil {
			return fmt.Errorf("could not set the %s: %w", step.what, err)
		}
	}

	var lifr unix.Lifreq
	if err := lifr.SetName(name); err != nil {
		return err
	}
	if err := unix.IoctlLifreq(sock, unix.SIOCGLIFFLAGS, &lifr); err != nil {
		return fmt.Errorf("could not read the flags: %w", err)
	}
	setLifrFlags(&lifr, lifrFlags(&lifr)|unix.IFF_UP)
	if err := unix.IoctlLifreq(sock, unix.SIOCSLIFFLAGS, &lifr); err != nil {
		return fmt.Errorf("could not bring it up: %w", err)
	}
	return nil
}

// addLogicalIf adds the next free logical interface to dev and returns its name, tunN:k.
func addLogicalIf(sock int, dev string) (string, error) {
	var lifr unix.Lifreq
	if err := lifr.SetName(dev); err != nil {
		return "", err
	}
	if err := unix.IoctlLifreq(sock, unix.SIOCLIFADDIF, &lifr); err != nil {
		return "", err
	}
	return lifrName(&lifr), nil
}

func lifrName(l *unix.Lifreq) string {
	b := make([]byte, 0, len(l.Name))
	for _, c := range l.Name {
		if c == 0 {
			break
		}
		b = append(b, byte(c))
	}
	return string(b)
}

// The members of struct lifreq's two unions are read and written as bytes in host order,
// which keeps the accesses aligned whatever Go makes of the [N]byte fields x/sys gives
// them as. Every member nebula uses starts at the beginning of its union.

// lifrFlags reads lifr_flags, a uint64_t in lifr_lifru.
func lifrFlags(l *unix.Lifreq) uint64 { return binary.NativeEndian.Uint64(l.Lifru[0:8]) }

func setLifrFlags(l *unix.Lifreq, f uint64) { binary.NativeEndian.PutUint64(l.Lifru[0:8], f) }

// lifrInt reads the i-th int of lifr_lifru: lifr_mtu and lifr_index are the first,
// lif_muxid[0] and lif_muxid[1] the first two.
func lifrInt(l *unix.Lifreq, i int) int {
	return int(int32(binary.NativeEndian.Uint32(l.Lifru[4*i : 4*i+4])))
}

func setLifrInt(l *unix.Lifreq, i int, v int) {
	binary.NativeEndian.PutUint32(l.Lifru[4*i:4*i+4], uint32(int32(v)))
}

// setLifrPPA writes lifr_ppa, a uint_t in lifr_lifru1.
func setLifrPPA(l *unix.Lifreq, ppa int) { binary.NativeEndian.PutUint32(l.Lifru1[0:4], uint32(ppa)) }

// setLifrAddr writes a into lifr_addr, the sockaddr_storage at the start of lifr_lifru.
func setLifrAddr(l *unix.Lifreq, a netip.Addr) { copy(l.Lifru[:], appendSockaddr(nil, a)) }

// checkOverlap refuses vpn networks that contain an address already on another
// interface. The kernel would then have two ways to reach that network, and the
// errors the routing socket returns then do not point at the cause.
func (t *tun) checkOverlap() error {
	ifs, err := net.Interfaces()
	if err != nil {
		t.l.Warn("could not list interfaces to check for overlapping networks", "error", err)
		return nil
	}
	for _, ifc := range ifs {
		if ifc.Name == t.Device || ifc.Flags&net.FlagLoopback != 0 {
			continue
		}
		addrs, err := ifc.Addrs()
		if err != nil {
			continue
		}
		for _, a := range addrs {
			ipn, ok := a.(*net.IPNet)
			if !ok {
				continue
			}
			addr, ok := netip.AddrFromSlice(ipn.IP)
			if !ok || addr.IsLinkLocalUnicast() {
				continue
			}
			addr = addr.Unmap()
			for _, cidr := range t.vpnNetworks {
				if cidr.Contains(addr) {
					return fmt.Errorf("vpn network %v overlaps %s on interface %s; "+
						"sign the certificate for a subnet that is not in use on this host", cidr, addr, ifc.Name)
				}
			}
		}
	}
	return nil
}

func (t *tun) reload(c *config.C, initial bool, r *config.Reload) error {
	change, routes, err := getAllRoutesFromConfig(t.l, c, t.vpnNetworks, initial)
	if err != nil {
		return err
	}

	if !initial && !change {
		return nil
	}

	routeTree, err := makeRouteTree(t.l, routes, true)
	if err != nil {
		return err
	}

	maxMTU := t.MTU
	for _, route := range routes {
		if !route.Install {
			continue
		}
		if route.MTU > t.mtuLimit {
			t.l.Warn("route mtu is above the largest the tun driver allows, using that instead",
				"route", route, "limit", t.mtuLimit)
		}
		if route.Metric != 0 {
			t.l.Warn("route metrics are not supported on illumos, ignoring it", "route", route)
		}
		maxMTU = max(maxMTU, t.routeMTU(route))
	}

	// Teach nebula how to handle the routes before establishing them in the system table
	oldRoutes := t.Routes.Swap(&routes)
	t.routeTree.Store(routeTree)

	t.mu.Lock()
	defer t.mu.Unlock()

	if initial || !t.active {
		// Activate sets it on the interface, and installs the routes just stored. After
		// Close there is no interface left to change.
		t.maxMTU = maxMTU
		return nil
	}

	// The kernel holds route MTUs to the interface's, so the interface grows before
	// larger routes go in, and shrinks only once they are gone.
	if maxMTU > t.maxMTU {
		t.reloadMTU(maxMTU, r)
	}
	defer func() {
		if maxMTU < t.maxMTU {
			t.reloadMTU(maxMTU, r)
		}
	}()

	// Remove first, if the system removes a wanted route hopefully it will be re-added next
	if err := t.removeRoutes(findRemovedRoutes(routes, *oldRoutes), r); err != nil {
		util.LogWithContextIfNeeded("Failed to remove routes", err, t.l)
		r.Failed()
	}

	// Ensure any routes we actually want are installed
	if err := t.addRoutes(true, r); err != nil {
		util.LogWithContextIfNeeded("Failed to add routes", err, t.l)
		r.Failed()
	}

	return nil
}

func (t *tun) RoutesFor(ip netip.Addr) routing.Gateways {
	r, _ := t.routeTree.Load().Lookup(ip)
	return r
}

func (t *tun) Networks() []netip.Prefix {
	return t.vpnNetworks
}

func (t *tun) Name() string {
	return t.Device
}

func (t *tun) Queues(int) ([]tio.Queue, error) {
	return []tio.Queue{tio.NewSingleQueue(t, defaultBatchBufSize)}, nil
}

func (t *tun) addRoutes(logErrors bool, rl *config.Reload) error {
	routes := *t.Routes.Load()

	for _, r := range routes {
		if !r.Install {
			continue
		}

		// tun.routes entries are inside a vpn network and unsafe_routes ones outside of
		// them; either way the route goes into the interface through a vpn address of the
		// same family.
		gw, err := selectGateway(r.Cidr, t.vpnNetworks)
		if err == nil {
			err = t.addRoute(r.Cidr, gw.Addr(), t.routeMTU(r))
		}
		if err != nil {
			retErr := util.NewContextualError("Failed to add route", map[string]any{"route": r}, err)
			if logErrors {
				retErr.Log(t.l)
				rl.Failed()
			} else {
				return retErr
			}
		} else {
			t.l.Info("Added route", "route", r)
		}
	}

	return nil
}

func (t *tun) removeRoutes(routes []Route, rl *config.Reload) error {
	for _, r := range routes {
		if !r.Install {
			// addRoutes never installs these
			continue
		}

		var err error
		if local, ok := t.vpnNetworkAddr(r.Cidr); ok {
			// A tun.routes entry for a whole vpn network replaced that network's own
			// route; put the network's route back rather than leave it without one.
			err = t.addRoute(r.Cidr, local, t.MTU)
		} else {
			var gw netip.Prefix
			gw, err = selectGateway(r.Cidr, t.vpnNetworks)
			if err == nil {
				err = t.delRoute(r.Cidr, gw.Addr())
			}
		}
		if errors.Is(err, unix.ESRCH) {
			t.l.Info("Route was already removed", "route", r)
		} else if err != nil {
			t.l.Error("Failed to remove route", "error", err, "route", r)
			rl.Failed()
		} else {
			t.l.Info("Removed route", "route", r)
		}
	}
	return nil
}

func (t *tun) reloadMTU(mtu int, r *config.Reload) {
	if err := t.setMTU(mtu); err != nil {
		util.LogWithContextIfNeeded("Failed to set the interface mtu", err, t.l)
		r.Failed()
		return
	}
	t.l.Info("Set interface mtu", "mtu", mtu, "oldMTU", t.maxMTU)
	t.maxMTU = mtu
}

// vpnNetworkAddr returns this host's address in the vpn network that prefix is exactly,
// if it is one. Such a prefix carries the network's own route.
func (t *tun) vpnNetworkAddr(prefix netip.Prefix) (netip.Addr, bool) {
	for _, n := range t.vpnNetworks {
		if n.Masked() == prefix.Masked() {
			return n.Addr(), true
		}
	}
	return netip.Addr{}, false
}

// routeMTU is the MTU a route is installed with: its own, or tun.mtu when it sets none,
// and never more than the interface can be given.
func (t *tun) routeMTU(r Route) int {
	if r.MTU > 0 {
		return min(r.MTU, t.mtuLimit)
	}
	return t.MTU
}

// addRoute sends everything in prefix straight into the tun interface. local is one of
// this host's own vpn addresses of the same family, so the route is an interface route
// (RTF_GATEWAY clear), what route(8) calls -interface. mtu is the route's MTU, 0 to
// leave it to the interface.
//
// RTM_ADD only reports EEXIST for an identical route, same prefix, gateway and
// interface, which is one nebula added before, on this interface; RTM_CHANGE then sets
// its MTU. A route another interface has for the prefix does not stop the add, and is
// not what the change finds: RTM_CHANGE looks a route up by prefix alone, and the
// RTA_IFP every message carries holds that lookup to this interface.
func (t *tun) addRoute(prefix netip.Prefix, local netip.Addr, mtu int) error {
	index := t.link(prefix.Addr().Is6()).index
	err := t.writeRouteMsg(buildRouteMsg(unix.RTM_ADD, t.seq.Add(1), prefix, local, index, mtu))
	if errors.Is(err, unix.EEXIST) {
		err = t.writeRouteMsg(buildRouteMsg(unix.RTM_CHANGE, t.seq.Add(1), prefix, local, index, mtu))
	}
	if err != nil {
		return fmt.Errorf("routing socket refused the route for %v: %w", prefix.Masked(), err)
	}
	return nil
}

// delRoute removes a route addRoute installed, and nothing else: the gateway and the
// interface have to match too. It returns unix.ESRCH if there was none.
func (t *tun) delRoute(prefix netip.Prefix, local netip.Addr) error {
	index := t.link(prefix.Addr().Is6()).index
	if err := t.writeRouteMsg(buildRouteMsg(unix.RTM_DELETE, t.seq.Add(1), prefix, local, index, 0)); err != nil {
		return fmt.Errorf("routing socket refused to remove the route for %v: %w", prefix.Masked(), err)
	}
	return nil
}

func (t *tun) writeRouteMsg(msg []byte) error {
	sock, err := unix.Socket(unix.AF_ROUTE, unix.SOCK_RAW, unix.AF_UNSPEC)
	if err != nil {
		return fmt.Errorf("unable to create AF_ROUTE socket: %w", err)
	}
	defer unix.Close(sock)

	_, err = unix.Write(sock, msg)
	return err
}

// buildRouteMsg lays out one routing socket message. illumos sockaddrs carry no length,
// so each one is the size of its family's sockaddr, appended right after the header in
// RTA_* bit order, as route(8) lays them out. A single address prefix becomes a host
// route, which takes no netmask. index is the interface the route is on, mtu above 0
// sets the route's MTU.
func buildRouteMsg(typ uint8, seq int32, prefix netip.Prefix, local netip.Addr, index int, mtu int) []byte {
	prefix = prefix.Masked()
	hdr := unix.RtMsghdr{
		Version: unix.RTM_VERSION,
		Type:    typ,
		Flags:   unix.RTF_UP | unix.RTF_STATIC,
		Addrs:   unix.RTA_DST | unix.RTA_GATEWAY | unix.RTA_IFP,
		Pid:     int32(os.Getpid()),
		Seq:     seq,
	}
	if mtu > 0 {
		hdr.Inits = unix.RTV_MTU
		hdr.Rmx.Mtu = uint32(mtu)
	}

	msg := make([]byte, unix.SizeofRtMsghdr, unix.SizeofRtMsghdr+3*unix.SizeofSockaddrInet6+unix.SizeofSockaddrDatalink)
	msg = appendSockaddr(msg, prefix.Addr())
	msg = appendSockaddr(msg, local)
	if prefix.IsSingleIP() {
		hdr.Flags |= unix.RTF_HOST
	} else {
		hdr.Addrs |= unix.RTA_NETMASK
		msg = appendSockaddr(msg, prefixToMask(prefix))
	}
	msg = appendSockaddrDl(msg, index)
	hdr.Msglen = uint16(len(msg))
	copy(msg, unsafe.Slice((*byte)(unsafe.Pointer(&hdr)), unix.SizeofRtMsghdr))
	return msg
}

// appendSockaddrDl appends a sockaddr_dl that names an interface by index alone,
// { family, index, type, nlen, alen, slen, data[244] }, which is all RTA_IFP reads.
func appendSockaddrDl(b []byte, index int) []byte {
	sa := make([]byte, unix.SizeofSockaddrDatalink)
	binary.NativeEndian.PutUint16(sa[0:2], unix.AF_LINK)
	binary.NativeEndian.PutUint16(sa[2:4], uint16(index))
	return append(b, sa...)
}

// appendSockaddr appends a as a sockaddr_in or sockaddr_in6 with port, flow info and
// scope zero: { family, port, addr, zero[8] } and { family, port, flowinfo, addr,
// scope_id, __sin6_src_id }.
func appendSockaddr(b []byte, a netip.Addr) []byte {
	if a.Is4() {
		sa := make([]byte, unix.SizeofSockaddrInet4)
		binary.NativeEndian.PutUint16(sa[0:2], unix.AF_INET)
		a4 := a.As4()
		copy(sa[4:8], a4[:])
		return append(b, sa...)
	}
	sa := make([]byte, unix.SizeofSockaddrInet6)
	binary.NativeEndian.PutUint16(sa[0:2], unix.AF_INET6)
	a16 := a.As16()
	copy(sa[8:24], a16[:])
	return append(b, sa...)
}
