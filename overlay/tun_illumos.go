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
//  4. on Close, close the mux fds, which unplumbs the interface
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
//
// tuntap's units belong to the host, not to a zone, and the driver lets any stream that
// opens /dev/tun attach to any unit, as a sniffer or as a further IP stream, and so read
// the packets nebula hands it in the clear and write packets nebula would send on. Giving
// a zone /dev/tun therefore gives its root the tun traffic of every zone on the host.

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
	"time"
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

// illumosTunMaxMsg is the largest STREAMS message tuntap takes, its mi_maxpsz: putmsg
// refuses a larger one with ERANGE.
const illumosTunMaxMsg = 2048

// oversizedWarnEvery is how often Write warns about the packets it had to drop.
const oversizedWarnEvery = time.Minute

var illumosTunNameRE = regexp.MustCompile(`^tun([0-9]+)$`)

type tun struct {
	Device      string
	vpnNetworks []netip.Prefix
	MTU         int // tun.mtu, the MTU of routes that do not set one
	maxMTU      int // the interface MTU: the largest of MTU and every route MTU
	mtuLimit    int // the largest MTU the driver allows the interface, read in plumb
	Routes      atomic.Pointer[[]Route]
	routeTree   atomic.Pointer[bart.Table[routing.Gateways]]
	l           *slog.Logger

	f   *os.File // the packet stream from step 1
	ip4 ipLink   // the IPv4 side of the interface, if any vpn network is IPv4
	ip6 ipLink   // the IPv6 side of the interface, if any vpn network is IPv6
	seq atomic.Int32

	// oversized counts the packets Write dropped for being larger than illumosTunMaxMsg,
	// and oversizedWarned is when it last warned about them, in unix nanoseconds.
	oversized       atomic.Uint64
	oversizedWarned atomic.Int64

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
	if err := checkMinMTU(t.MTU, vpnNetworks); err != nil {
		return nil, err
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

// checkMinMTU refuses a tun.mtu that IP would only refuse once the interface is up, with
// a bare EINVAL: below 1280 when any vpn network is IPv6 (RFC 8200), below 68 otherwise.
func checkMinMTU(mtu int, vpnNetworks []netip.Prefix) error {
	least, family := 68, "IPv4"
	for _, n := range vpnNetworks {
		if n.Addr().Is6() {
			least, family = 1280, "IPv6"
			break
		}
	}
	if mtu < least {
		return fmt.Errorf("tun.mtu %d is below %d, the smallest %s allows", mtu, least, family)
	}
	return nil
}

// tunUnitFromName returns the unit tun.dev asks for, or -1 for the first free one when
// the name is not one the driver can give out.
func tunUnitFromName(l *slog.Logger, name string) int {
	if m := illumosTunNameRE.FindStringSubmatch(name); m != nil {
		if unit, err := strconv.Atoi(m[1]); err == nil && unit < illumosTunUnits {
			return unit
		}
	}
	l.Warn("interface name must be tun0 to tun19 on illumos, using the first free unit", "name", name)
	return -1
}

// ipLink is one address family's stream of the interface, linked under that family's IP mux.
// The zero value is not "not plumbed": muxFd 0 is a real descriptor, so every ipLink
// that is not linked is made as notPlumbed.
type ipLink struct {
	muxFd int // -1 when the family is not plumbed; closing it unplumbs the family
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

	// Routing messages name the interface by index. The MTU of a freshly plumbed interface
	// is the largest it can be given: IP takes it from the driver's dl_max_sdu, which
	// tuntap fixes at 1500, and refuses a larger MTU with EINVAL.
	for _, v6 := range []bool{false, true} {
		link := t.link(v6)
		if !link.plumbed() {
			continue
		}
		var lifr *unix.Lifreq
		if lifr, err = lifIoctl(v6, t.Device, unix.SIOCGLIFINDEX, nil); err != nil {
			return fmt.Errorf("could not read the %s interface index of %s: %w", familyName(v6), t.Device, err)
		}
		link.index = lifrInt(lifr)
		if lifr, err = lifIoctl(v6, t.Device, unix.SIOCGLIFMTU, nil); err != nil {
			return fmt.Errorf("could not read the %s mtu of %s: %w", familyName(v6), t.Device, err)
		}
		if mtu := lifrInt(lifr); t.mtuLimit == 0 || mtu < t.mtuLimit {
			t.mtuLimit = mtu
		}
	}
	if t.mtuLimit <= 0 {
		return fmt.Errorf("%s reports no usable mtu", t.Device)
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
			return notPlumbed, nameErr(name, family, err)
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
			return notPlumbed, nameErr(name, family, err)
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

	setLifrInt(&lifr, muxID) // lifr_ip_muxid
	if err = unix.IoctlLifreq(muxFd, unix.SIOCSLIFMUXID, &lifr); err != nil {
		// Closing muxFd on the way out undoes the link
		return notPlumbed, fmt.Errorf("could not set the %s mux id of %s: %w", family, name, err)
	}

	return ipLink{muxFd: muxFd}, nil
}

// nameErr explains a failure to name the stream tunN. nebula's own interfaces go away
// with the process, so one that is already there was linked persistently (I_PLINK) by a
// program that has since died while holding this unit: a nebula from before it used
// I_LINK, or another tun user such as OpenVPN or tinc.
func nameErr(name, family string, err error) error {
	if !errors.Is(err, unix.EEXIST) {
		return fmt.Errorf("could not name %s for %s: %w", name, family, err)
	}
	cmd := "ifconfig " + name + " unplumb"
	if family == "IPv6" {
		cmd = "ifconfig " + name + " inet6 unplumb"
	}
	return fmt.Errorf("an %s interface %s is left over from before, remove it with `%s`: %w", family, name, cmd, err)
}

// unplumb removes the interface from every family it was linked into by closing the mux
// fds; the kernel unlinks the streams on them. Logical interfaces, addresses and the
// routes through the interface go with it.
func (t *tun) unplumb() {
	for _, link := range []*ipLink{&t.ip6, &t.ip4} {
		if link.plumbed() {
			_ = unix.Close(link.muxFd)
			link.muxFd = -1
		}
	}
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
		t.mu.Lock()
		t.active = false
		t.unplumb()
		t.mu.Unlock()
		if t.f != nil {
			if err := t.f.Close(); err != nil {
				t.closeErr = fmt.Errorf("error closing tun file: %w", err)
			}
		}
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

// Write pushes one IP packet onto the tun device, as one STREAMS message.
//
// tuntap takes at most illumosTunMaxMsg bytes in a message. A larger packet can only come
// from a peer whose tun.mtu is above that, and is dropped here like one a full queue
// would drop: an error would be logged for every such packet, and a peer could flood the
// log with them. Write warns about the drops at most once every oversizedWarnEvery.
func (t *tun) Write(from []byte) (int, error) {
	if len(from) == 0 {
		// tuntap reads the IP version from the first byte without checking the length
		return 0, syscall.EIO
	}
	if len(from) > illumosTunMaxMsg {
		t.dropOversized(len(from))
		return len(from), nil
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

// dropOversized counts a packet Write could not hand to the driver, and warns about the
// drops unless it did so in the last oversizedWarnEvery.
func (t *tun) dropOversized(size int) {
	dropped := t.oversized.Add(1)
	now := time.Now().UnixNano()
	last := t.oversizedWarned.Load()
	if last != 0 && now-last < int64(oversizedWarnEvery) {
		return
	}
	if !t.oversizedWarned.CompareAndSwap(last, now) {
		return
	}
	t.l.Warn("Dropped packets larger than the tun driver takes; keep tun.mtu on this host's peers at or below the limit",
		"size", size, "limit", illumosTunMaxMsg, "dropped", dropped)
}

func (t *tun) Activate() error {
	if err := t.checkOverlap(); err != nil {
		return err
	}

	t.mu.Lock()
	defer t.mu.Unlock()

	seen := map[bool]bool{}
	for _, cidr := range t.vpnNetworks {
		v6 := cidr.Addr().Is6()

		// The first network of a family goes on the interface itself, every further one
		// gets a logical interface of its own.
		name := t.Device
		if seen[v6] {
			lifr, err := lifIoctl(v6, t.Device, unix.SIOCLIFADDIF, nil)
			if err != nil {
				return fmt.Errorf("failed to add a logical interface for %v: %w", cidr, err)
			}
			name = lifrName(lifr)
		}
		seen[v6] = true

		if err := configureIf(name, cidr); err != nil {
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
		if _, err := lifIoctl(v6, t.Device, unix.SIOCSLIFMTU, func(l *unix.Lifreq) { setLifrInt(l, mtu) }); err != nil {
			return fmt.Errorf("could not set the %s mtu of %s to %d: %w", familyName(v6), t.Device, mtu, err)
		}
	}
	return nil
}

// lifIoctl runs one SIOC*LIF* ioctl for the interface name in one family, through a
// socket of that family, and returns the request as the kernel left it. set fills in
// the request before it goes out.
func lifIoctl(v6 bool, name string, req int, set func(*unix.Lifreq)) (*unix.Lifreq, error) {
	af := unix.AF_INET
	if v6 {
		af = unix.AF_INET6
	}
	sock, err := unix.Socket(af, unix.SOCK_DGRAM|unix.SOCK_CLOEXEC, 0)
	if err != nil {
		return nil, fmt.Errorf("could not open an %s socket: %w", familyName(v6), err)
	}
	defer unix.Close(sock)

	var lifr unix.Lifreq
	if err := lifr.SetName(name); err != nil {
		return nil, err
	}
	if set != nil {
		set(&lifr)
	}
	if err := unix.IoctlLifreq(sock, req, &lifr); err != nil {
		return nil, err
	}
	return &lifr, nil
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

// configureIf gives the (possibly logical) interface name the address of cidr, as a point
// to point link whose far end is this host itself, and brings it up; addRoute then sends
// the whole network through it. This is the "topology subnet" setup OpenVPN uses.
func configureIf(name string, cidr netip.Prefix) error {
	v6 := cidr.Addr().Is6()
	for _, step := range []struct {
		what string
		req  int
		addr netip.Addr
	}{
		{"address", unix.SIOCSLIFADDR, cidr.Addr()},
		{"destination", unix.SIOCSLIFDSTADDR, cidr.Addr()},
		{"netmask", unix.SIOCSLIFNETMASK, prefixToMask(cidr)},
	} {
		if _, err := lifIoctl(v6, name, step.req, func(l *unix.Lifreq) { setLifrAddr(l, step.addr) }); err != nil {
			return fmt.Errorf("could not set the %s: %w", step.what, err)
		}
	}

	lifr, err := lifIoctl(v6, name, unix.SIOCGLIFFLAGS, nil)
	if err != nil {
		return fmt.Errorf("could not read the flags: %w", err)
	}
	up := lifrFlags(lifr) | unix.IFF_UP
	if _, err := lifIoctl(v6, name, unix.SIOCSLIFFLAGS, func(l *unix.Lifreq) { setLifrFlags(l, up) }); err != nil {
		return fmt.Errorf("could not bring it up: %w", err)
	}
	return nil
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

// lifrInt reads the int at the start of lifr_lifru: lifr_mtu, lifr_index or
// lif_muxid[0], the ip mux id.
func lifrInt(l *unix.Lifreq) int { return int(int32(binary.NativeEndian.Uint32(l.Lifru[0:4]))) }

func setLifrInt(l *unix.Lifreq, v int) { binary.NativeEndian.PutUint32(l.Lifru[0:4], uint32(int32(v))) }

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
	t.removeRoutes(findRemovedRoutes(routes, *oldRoutes), r)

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

func (t *tun) removeRoutes(routes []Route, rl *config.Reload) {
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
