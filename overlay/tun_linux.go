//go:build !android && !e2e_testing

package overlay

import (
	"errors"
	"fmt"
	"log/slog"
	"net"
	"net/netip"
	"os"
	"strings"
	"sync"
	"sync/atomic"
	"time"
	"unsafe"

	"github.com/gaissmai/bart"
	"github.com/slackhq/nebula/config"
	"github.com/slackhq/nebula/overlay/tio"
	"github.com/slackhq/nebula/routing"
	"github.com/slackhq/nebula/util"
	"github.com/vishvananda/netlink"
	"golang.org/x/sys/unix"
)

type tun struct {
	readers      tio.QueueSet
	closeLock    sync.Mutex
	Device       string
	vpnNetworks  []netip.Prefix
	MaxMTU       int
	DefaultMTU   int
	TXQueueLen   int
	deviceIndex  int
	ioctlFd      uintptr
	vnetHdr      bool
	offloadFlags uint

	Routes                    atomic.Pointer[[]Route]
	routeTree                 atomic.Pointer[bart.Table[routing.Gateways]]
	routeChan                 chan struct{}
	useSystemRoutes           bool
	useSystemRoutesBufferSize int
	policyRules               []netlink.Rule
	policyRoutes              []netlink.Route

	// These are routes learned from `tun.use_system_route_table`
	// stored here to make it easier to restore them after a reload
	routesFromSystem     map[netip.Prefix]routing.Gateways
	routesFromSystemLock sync.Mutex

	l *slog.Logger
}

func (t *tun) Networks() []netip.Prefix {
	return t.vpnNetworks
}

type ifReq struct {
	Name  [16]byte
	Flags uint16
	pad   [8]byte
}

type ifreqMTU struct {
	Name [16]byte
	MTU  int32
	pad  [8]byte
}

type ifreqQLEN struct {
	Name  [16]byte
	Value int32
	pad   [8]byte
}

func newTunFromFd(c *config.C, l *slog.Logger, deviceFd int, vpnNetworks []netip.Prefix) (*tun, error) {
	// We don't know what flags the caller opened this fd with and can't turn
	// on IFF_VNET_HDR after TUNSETIFF, so skip offload on inherited fds.
	return newTunGeneric(c, l, deviceFd, false, 0, vpnNetworks, "tun0")
}

// openTunDev opens /dev/net/tun, creating the device node first if it's
// missing (docker containers occasionally omit it).
func openTunDev() (int, error) {
	fd, err := unix.Open("/dev/net/tun", os.O_RDWR, 0)
	if err == nil {
		return fd, nil
	}
	if !os.IsNotExist(err) {
		return -1, err
	}
	if err = os.MkdirAll("/dev/net", 0755); err != nil {
		return -1, fmt.Errorf("/dev/net/tun doesn't exist, failed to mkdir -p /dev/net: %w", err)
	}
	if err = unix.Mknod("/dev/net/tun", unix.S_IFCHR|0600, int(unix.Mkdev(10, 200))); err != nil {
		return -1, fmt.Errorf("failed to create /dev/net/tun: %w", err)
	}
	fd, err = unix.Open("/dev/net/tun", os.O_RDWR, 0)
	if err != nil {
		return -1, fmt.Errorf("created /dev/net/tun, but still failed: %w", err)
	}
	return fd, nil
}

// tunSetIff runs TUNSETIFF with the given flags and returns the kernel-chosen device name on success.
func tunSetIff(fd int, name string, flags uint16) (string, error) {
	var req ifReq
	req.Flags = flags
	copy(req.Name[:], name)
	if err := ioctl(uintptr(fd), uintptr(unix.TUNSETIFF), uintptr(unsafe.Pointer(&req))); err != nil {
		return "", err
	}
	return strings.Trim(string(req.Name[:]), "\x00"), nil
}

// tsoOffloadFlags are the TUN_F_* bits we ask the kernel to enable when a TSO-capable TUN is available.
const tsoOffloadFlags = unix.TUN_F_CSUM | unix.TUN_F_TSO4 | unix.TUN_F_TSO6 | unix.TUN_F_TSO_ECN

// usoAndTSOOffloadFlags adds UDP Segmentation Offload to tsoOffloadFlags.
// Requires Linux >= 6.2; older kernels reject it and we fall back to TCP-only TSO
const usoAndTSOOffloadFlags = tsoOffloadFlags | unix.TUN_F_USO4 | unix.TUN_F_USO6

func offloadUSOEnabled(offloadFlags uint) bool {
	return offloadFlags&(unix.TUN_F_USO4|unix.TUN_F_USO6) != 0
}

func newTun(c *config.C, l *slog.Logger, vpnNetworks []netip.Prefix, multiqueue bool) (*tun, error) {
	var err error
	// IFF_TUN_EXCL prevents us from attaching to an already-running tun
	baseFlags := uint16(unix.IFF_TUN | unix.IFF_NO_PI | unix.IFF_TUN_EXCL)
	if multiqueue {
		baseFlags |= unix.IFF_MULTI_QUEUE
	}
	nameStr := c.GetString("tun.dev", "")
	useOffloads := c.GetBool("tun.use_offloads", false)

	var fd int
	var name string
	var offloadFlags uint
	if useOffloads {
		fd, err = openTunDev()
		if err != nil {
			return nil, err
		}
		// First try to enable IFF_VNET_HDR via TUNSETIFF and negotiate TUN_F_* offloads
		// We try TSO+USO first, fall back to TSO-only on kernels without USO (Linux < 6.2),
		// and finally give up on virtio headers entirely and reopen as a plain TUN if neither offload mask is accepted.

		// offloadFlags is the exact TUN_F_* mask the kernel accepted.
		// We save it so addQueue can replay the identical device-wide mask on added queues
		name, err = tunSetIff(fd, nameStr, baseFlags|unix.IFF_VNET_HDR)
		if err != nil {
			_ = unix.Close(fd)
			useOffloads = false
		} else {
			if err = ioctl(uintptr(fd), unix.TUNSETOFFLOAD, uintptr(usoAndTSOOffloadFlags)); err == nil {
				offloadFlags = usoAndTSOOffloadFlags
			} else if err = ioctl(uintptr(fd), unix.TUNSETOFFLOAD, uintptr(tsoOffloadFlags)); err == nil {
				offloadFlags = tsoOffloadFlags
			} else {
				l.Warn("Failed to enable TUN offload (TSO); proceeding without virtio headers", "error", err)
				_ = unix.Close(fd)
				useOffloads = false
			}
		}
	}

	if !useOffloads {
		fd, err = openTunDev()
		if err != nil {
			return nil, err
		}
		name, err = tunSetIff(fd, nameStr, baseFlags)
		if err != nil {
			_ = unix.Close(fd)
			return nil, &NameError{Name: nameStr, Underlying: err}
		}
	}

	l.Info("TUN offload status", "tso", useOffloads, "uso", offloadUSOEnabled(offloadFlags))

	t, err := newTunGeneric(c, l, fd, useOffloads, offloadFlags, vpnNetworks, name)
	if err != nil {
		return nil, err
	}

	t.Device = name
	// Only read when we create the device, an fd handed to us already has its name and offloads
	c.RegisterReloadCallback(func(c *config.C, r *config.Reload) {
		r.RestartRequiredIfChanged("tun.dev", "tun.use_offloads")
	})

	return t, nil
}

// newTunGeneric does all the stuff common to different tun initialization paths.
// It will close your files on error.
// offloadFlags is the TUN_F_* mask newTun negotiated (ignored when vnetHdr is false)
func newTunGeneric(c *config.C, l *slog.Logger, fd int, vnetHdr bool, offloadFlags uint, vpnNetworks []netip.Prefix, name string) (*tun, error) {
	var qs tio.QueueSet
	var err error
	if vnetHdr {
		qs, err = tio.NewOffloadQueueSet(offloadUSOEnabled(offloadFlags), l)
	} else {
		qs, err = tio.NewPollQueueSet()
	}

	if err != nil {
		_ = unix.Close(fd)
		return nil, err
	}
	err = qs.Add(fd)
	if err != nil {
		// Add only appends on success, so closing the set here can't
		// double-close fd; it releases the set's shutdown eventfd.
		_ = unix.Close(fd)
		_ = qs.Close()
		return nil, err
	}

	t := &tun{
		Device:                    name,
		readers:                   qs,
		closeLock:                 sync.Mutex{},
		vnetHdr:                   vnetHdr,
		offloadFlags:              offloadFlags,
		vpnNetworks:               vpnNetworks,
		TXQueueLen:                c.GetInt("tun.tx_queue", 5000),
		useSystemRoutes:           c.GetBool("tun.use_system_route_table", false),
		useSystemRoutesBufferSize: c.GetInt("tun.use_system_route_table_buffer_size", 0),
		routesFromSystem:          map[netip.Prefix]routing.Gateways{},
		l:                         l,
	}

	if err = t.reload(c, true, nil); err != nil {
		_ = t.Close()
		return nil, err
	}

	c.RegisterReloadCallback(func(c *config.C, r *config.Reload) {
		r.RestartRequiredIfChanged("tun.tx_queue", "tun.use_system_route_table", "tun.use_system_route_table_buffer_size")
		err := t.reload(c, false, r)
		if err != nil {
			util.LogWithContextIfNeeded("failed to reload tun device", err, t.l)
			r.Failed()
		}
	})

	return t, nil
}

func (t *tun) reload(c *config.C, initial bool, r *config.Reload) error {
	routeChange, routes, err := getAllRoutesFromConfig(t.l, c, t.vpnNetworks, initial)
	if err != nil {
		return err
	}

	if !initial && !routeChange && !c.HasChanged("tun.mtu") {
		return nil
	}

	// Only the mtu changed. The routes are the same, parse them again so the ones without their own mtu pick up the
	// new default. Without this an mtu change would remove them all
	if !routeChange {
		_, routes, err = getAllRoutesFromConfig(t.l, c, t.vpnNetworks, true)
		if err != nil {
			return err
		}
	}

	routeTree, err := makeRouteTree(t.l, routes, true)
	if err != nil {
		return err
	}

	// Bring along any routes learned from the system route table on reload. Hold the lock until the new tree is
	// stored so a concurrent system route update can't be lost between the copy and the store.
	t.routesFromSystemLock.Lock()
	for dst, gw := range t.routesFromSystem {
		routeTree.Insert(dst, gw)
	}

	oldDefaultMTU := t.DefaultMTU
	oldMaxMTU := t.MaxMTU
	newDefaultMTU := getMTU(t.l, c)
	newMaxMTU := newDefaultMTU
	for i, r := range routes {
		if r.MTU == 0 {
			routes[i].MTU = newDefaultMTU
		}

		if r.MTU > newMaxMTU {
			newMaxMTU = r.MTU
		}
	}

	if err = t.applyPolicyRules(routes, netlink.RuleAdd, netlink.RuleDel); err != nil {
		return err
	}

	t.MaxMTU = newMaxMTU
	t.DefaultMTU = newDefaultMTU

	// Teach nebula how to handle the routes before establishing them in the system table
	oldRoutes := t.Routes.Swap(&routes)
	t.routeTree.Store(routeTree)
	t.routesFromSystemLock.Unlock()

	if !initial {
		if oldMaxMTU != newMaxMTU {
			t.setMTU(r)
			t.l.Info("Set max MTU", "mtu", t.MaxMTU, "oldMTU", oldMaxMTU)
		}

		if oldDefaultMTU != newDefaultMTU {
			for i := range t.vpnNetworks {
				err := t.setDefaultRoute(t.vpnNetworks[i])
				if err != nil {
					t.l.Error(err.Error())
					r.Failed()
				} else {
					t.l.Info("Set default MTU", "mtu", t.DefaultMTU, "oldMTU", oldDefaultMTU)
				}
			}
		}

		// Remove first, if the system removes a wanted route hopefully it will be re-added next
		t.removeRoutes(findRemovedRoutes(routes, *oldRoutes), r)

		// Ensure any routes we actually want are installed
		err = t.addRoutes(true, r)
		if err != nil {
			// This should never be called since addRoutes should log its own errors in a reload condition
			util.LogWithContextIfNeeded("Failed to refresh routes", err, t.l)
			r.Failed()
		}
	}

	return nil
}

// Queues opens additional kernel multiqueue fds until the device has n queues, then returns them all.
func (t *tun) Queues(n int) ([]tio.Queue, error) {
	for len(t.readers.Queues()) < n {
		if err := t.addQueue(); err != nil {
			return nil, err
		}
	}
	return t.readers.Queues(), nil
}

// addQueue opens one more IFF_MULTI_QUEUE fd on the device and adds it to the queue set.
func (t *tun) addQueue() error {
	t.closeLock.Lock()
	defer t.closeLock.Unlock()

	fd, err := unix.Open("/dev/net/tun", os.O_RDWR, 0)
	if err != nil {
		return err
	}

	flags := uint16(unix.IFF_TUN | unix.IFF_NO_PI | unix.IFF_MULTI_QUEUE)
	if t.vnetHdr {
		flags |= unix.IFF_VNET_HDR
	}
	if _, err = tunSetIff(fd, t.Device, flags); err != nil {
		_ = unix.Close(fd)
		return err
	}

	if t.vnetHdr {
		if err = ioctl(uintptr(fd), unix.TUNSETOFFLOAD, uintptr(t.offloadFlags)); err != nil {
			_ = unix.Close(fd)
			return fmt.Errorf("failed to enable offload on multiqueue tun fd: %w", err)
		}
	}

	err = t.readers.Add(fd)
	if err != nil {
		_ = unix.Close(fd)
		return err
	}

	return nil
}

func (t *tun) RoutesFor(ip netip.Addr) routing.Gateways {
	r, _ := t.routeTree.Load().Lookup(ip)
	return r
}

func (t *tun) deviceBytes() (o [16]byte) {
	for i, c := range t.Device {
		o[i] = byte(c)
	}
	return
}

func hasNetlinkAddr(al []*netlink.Addr, x netlink.Addr) bool {
	for i := range al {
		if al[i].Equal(x) {
			return true
		}
	}
	return false
}

// addIPs uses netlink to add all addresses that don't exist, then it removes ones that should not be there
func (t *tun) addIPs(link netlink.Link) error {
	newAddrs := make([]*netlink.Addr, len(t.vpnNetworks))
	for i := range t.vpnNetworks {
		newAddrs[i] = &netlink.Addr{
			IPNet: &net.IPNet{
				IP:   t.vpnNetworks[i].Addr().AsSlice(),
				Mask: net.CIDRMask(t.vpnNetworks[i].Bits(), t.vpnNetworks[i].Addr().BitLen()),
			},
			Label: t.vpnNetworks[i].Addr().Zone(),
		}
	}

	//add all new addresses
	for i := range newAddrs {
		//AddrReplace still adds new IPs, but if their properties change it will change them as well
		if err := netlink.AddrReplace(link, newAddrs[i]); err != nil {
			return err
		}
	}

	//iterate over remainder, remove whoever shouldn't be there
	al, err := netlink.AddrList(link, netlink.FAMILY_ALL)
	if err != nil {
		//RTM_GETADDR dumps the whole system, so any concurrent address change
		//interrupts it - including the kernel's async tentative->preferred
		//flip of an IPv6 address the AddrReplace calls above just added,
		//which makes this a race against our own setup. Partial results are
		//still returned; the worst case is a stale address surviving until
		//the next config reload, which beats failing startup over it.
		if !errors.Is(err, netlink.ErrDumpInterrupted) {
			return fmt.Errorf("failed to get tun address list: %s", err)
		}
		t.l.Warn("tun address list dump was interrupted, stale addresses may remain")
	}

	for i := range al {
		if hasNetlinkAddr(newAddrs, al[i]) {
			continue
		}
		err = netlink.AddrDel(link, &al[i])
		if err != nil {
			t.l.Error("failed to remove address from tun address list", "error", err)
		} else {
			t.l.Info("removed address not listed in cert(s)", "removed", al[i].String())
		}
	}

	return nil
}

func (t *tun) Activate() error {
	devName := t.deviceBytes()

	if t.useSystemRoutes {
		t.watchRoutes()
	}

	s, err := unix.Socket(
		unix.AF_INET, //because everything we use t.ioctlFd for is address family independent, this is fine
		unix.SOCK_DGRAM,
		unix.IPPROTO_IP,
	)
	if err != nil {
		return err
	}
	t.ioctlFd = uintptr(s)

	// Set the device name
	ifrf := ifReq{Name: devName}
	if err = ioctl(t.ioctlFd, unix.SIOCGIFFLAGS, uintptr(unsafe.Pointer(&ifrf))); err != nil {
		return fmt.Errorf("failed to set tun device name: %s", err)
	}

	link, err := netlink.LinkByName(t.Device)
	if err != nil {
		return fmt.Errorf("failed to get tun device link: %s", err)
	}

	t.deviceIndex = link.Attrs().Index

	// Setup our default MTU
	t.setMTU(nil)

	// Set the transmit queue length
	ifrq := ifreqQLEN{Name: devName, Value: int32(t.TXQueueLen)}
	if err = ioctl(t.ioctlFd, unix.SIOCSIFTXQLEN, uintptr(unsafe.Pointer(&ifrq))); err != nil {
		// If we can't set the queue length nebula will still work but it may lead to packet loss
		t.l.Error("Failed to set tun tx queue length", "error", err)
	}

	const modeNone = 1
	if err = netlink.LinkSetIP6AddrGenMode(link, modeNone); err != nil {
		t.l.Warn("Failed to disable link local address generation", "error", err)
	}

	if err = t.addIPs(link); err != nil {
		return err
	}

	// Bring up the interface
	ifrf.Flags = ifrf.Flags | unix.IFF_UP
	if err = ioctl(t.ioctlFd, unix.SIOCSIFFLAGS, uintptr(unsafe.Pointer(&ifrf))); err != nil {
		return fmt.Errorf("failed to bring the tun device up: %s", err)
	}

	//set route MTU
	for i := range t.vpnNetworks {
		if err = t.setDefaultRoute(t.vpnNetworks[i]); err != nil {
			return fmt.Errorf("failed to set default route MTU: %w", err)
		}
	}

	// Set the routes
	if err = t.addRoutes(false, nil); err != nil {
		return err
	}

	// Run the interface
	ifrf.Flags = ifrf.Flags | unix.IFF_UP | unix.IFF_RUNNING
	if err = ioctl(t.ioctlFd, unix.SIOCSIFFLAGS, uintptr(unsafe.Pointer(&ifrf))); err != nil {
		return fmt.Errorf("failed to run tun device: %s", err)
	}

	return nil
}

func (t *tun) setMTU(r *config.Reload) {
	// Set the MTU on the device
	ifm := ifreqMTU{Name: t.deviceBytes(), MTU: int32(t.MaxMTU)}
	if err := ioctl(t.ioctlFd, unix.SIOCSIFMTU, uintptr(unsafe.Pointer(&ifm))); err != nil {
		// This is currently a non fatal condition because the route table must have the MTU set appropriately as well
		t.l.Error("Failed to set tun mtu", "error", err)
		r.Failed()
	}
}

func (t *tun) setDefaultRoute(cidr netip.Prefix) error {
	dr := &net.IPNet{
		IP:   cidr.Masked().Addr().AsSlice(),
		Mask: net.CIDRMask(cidr.Bits(), cidr.Addr().BitLen()),
	}

	nr := netlink.Route{
		LinkIndex: t.deviceIndex,
		Dst:       dr,
		MTU:       t.DefaultMTU,
		AdvMSS:    t.advMSS(Route{}),
		Scope:     unix.RT_SCOPE_LINK,
		Src:       net.IP(cidr.Addr().AsSlice()),
		Protocol:  unix.RTPROT_KERNEL,
		Table:     mainRouteTable,
		Type:      unix.RTN_UNICAST,
	}
	// Match the metric the kernel uses for its auto-installed connected route,
	// so RouteReplace overwrites it in place instead of adding a second route at a worse metric.
	// IPv6 connected routes are installed at metric 256 (IP6_RT_PRIO_KERN); IPv4 uses 0.
	// Without this, the kernel route wins lookups and our MTU / AdvMSS / Features never apply on v6.
	if cidr.Addr().Is6() {
		nr.Priority = 256
	}
	err := netlink.RouteReplace(&nr)
	if err != nil {
		t.l.Warn("Failed to set default route MTU, retrying", "error", err, "cidr", cidr)
		//retry twice more -- on some systems there appears to be a race condition where if we set routes too soon, netlink says `invalid argument`
		for range 2 {
			time.Sleep(100 * time.Millisecond)
			err = netlink.RouteReplace(&nr)
			if err == nil {
				break
			} else {
				t.l.Warn("Failed to set default route MTU, retrying",
					"error", err,
					"cidr", cidr,
					"mtu", t.DefaultMTU,
				)
			}
		}
		if err != nil {
			return fmt.Errorf("failed to set mtu %v on the default route %v; %v", t.DefaultMTU, dr, err)
		}
	}

	return nil
}

func (t *tun) addRoutes(logErrors bool, rl *config.Reload) error {
	if err := t.syncPolicyRoutes(*t.Routes.Load(), netlink.RouteAdd, netlink.RouteDel); err != nil {
		if !logErrors {
			return err
		}
		t.l.Error("Failed to refresh overlay policy routes", "error", err)
		rl.Failed()
	}

	// Path routes
	routes := *t.Routes.Load()
	for _, r := range routes {
		if !r.Install {
			continue
		}

		dr := &net.IPNet{
			IP:   r.Cidr.Masked().Addr().AsSlice(),
			Mask: net.CIDRMask(r.Cidr.Bits(), r.Cidr.Addr().BitLen()),
		}

		nr := netlink.Route{
			LinkIndex: t.deviceIndex,
			Dst:       dr,
			MTU:       r.MTU,
			AdvMSS:    t.advMSS(r),
			Scope:     unix.RT_SCOPE_LINK,
			Table:     r.Table,
		}

		if r.Metric > 0 {
			nr.Priority = r.Metric
		}

		err := netlink.RouteReplace(&nr)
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

func (t *tun) syncPolicyRoutes(routes []Route, add, del func(*netlink.Route) error) error {
	customTables := make(map[int]struct{})
	for _, r := range routes {
		if r.Install && r.Table != mainRouteTable {
			customTables[r.Table] = struct{}{}
		}
	}
	var errs error
	owned := make([]netlink.Route, 0, len(t.policyRoutes))
	for _, route := range t.policyRoutes {
		if _, keep := customTables[route.Table]; !keep {
			if err := del(&route); err == nil || errors.Is(err, unix.ESRCH) || errors.Is(err, unix.ENOENT) {
				continue
			} else {
				errs = errors.Join(errs, fmt.Errorf("failed to remove overlay route from table %d: %w", route.Table, err))
			}
		}
		owned = append(owned, route)
	}
	t.policyRoutes = owned
	for table := range customTables {
		for _, network := range t.vpnNetworks {
			nr := netlink.Route{
				LinkIndex: t.deviceIndex,
				Dst:       &net.IPNet{IP: network.Masked().Addr().AsSlice(), Mask: net.CIDRMask(network.Bits(), network.Addr().BitLen())},
				Scope:     unix.RT_SCOPE_LINK,
				Table:     table,
				Protocol:  unix.RTPROT_STATIC,
			}
			if err := add(&nr); err != nil {
				if !errors.Is(err, unix.EEXIST) {
					errs = errors.Join(errs, fmt.Errorf("failed to add overlay route to table %d: %w", table, err))
				}
				continue
			}
			// Only delete routes that we created, never pre-existing routes.
			tracked := false
			for _, route := range t.policyRoutes {
				if route.Equal(nr) {
					tracked = true
					break
				}
			}
			if !tracked {
				t.policyRoutes = append(t.policyRoutes, nr)
			}
		}
	}

	return errs
}

func policyRulesForRoutes(routes []Route) []netlink.Rule {
	newRules := make([]netlink.Rule, 0)
	seen := make(map[string]struct{})
	for _, r := range routes {
		if !r.Install || r.Source == nil || r.Table == mainRouteTable {
			continue
		}
		rule := netlink.NewRule()
		rule.Priority = r.Priority
		rule.Table = r.Table
		rule.Src = &net.IPNet{IP: r.Source.Masked().Addr().AsSlice(), Mask: net.CIDRMask(r.Source.Bits(), r.Source.Addr().BitLen())}
		key := rule.String()
		if _, ok := seen[key]; ok {
			continue
		}
		seen[key] = struct{}{}
		newRules = append(newRules, *rule)
	}
	return newRules
}

func (t *tun) applyPolicyRules(routes []Route, add, del func(*netlink.Rule) error) (retErr error) {
	newRules := policyRulesForRoutes(routes)
	oldRules := t.policyRules
	active := make(map[string]netlink.Rule, len(oldRules))
	wanted := make(map[string]bool, len(newRules))
	for _, rule := range oldRules {
		active[rule.String()] = rule
	}
	var added, removed []netlink.Rule
	defer func() {
		if retErr != nil {
			for _, rule := range removed {
				if err := add(&rule); err != nil && !errors.Is(err, unix.EEXIST) {
					retErr = errors.Join(retErr, fmt.Errorf("failed to restore policy rule %s: %w", rule.String(), err))
				} else if err == nil {
					active[rule.String()] = rule
				}
			}
			for _, rule := range added {
				if err := del(&rule); err != nil && !errors.Is(err, unix.ESRCH) && !errors.Is(err, unix.ENOENT) {
					retErr = errors.Join(retErr, fmt.Errorf("failed to roll back policy rule %s: %w", rule.String(), err))
				} else {
					delete(active, rule.String())
				}
			}
		}
		t.policyRules = make([]netlink.Rule, 0, len(active))
		for _, rule := range active {
			t.policyRules = append(t.policyRules, rule)
		}
	}()

	// Keep existing rules active until all replacements have been installed.
	for _, rule := range newRules {
		key := rule.String()
		wanted[key] = true
		if _, ok := active[key]; ok {
			continue
		}
		if err := add(&rule); err != nil {
			if errors.Is(err, unix.EEXIST) {
				continue
			}
			return fmt.Errorf("failed to add policy rule %s: %w", rule.String(), err)
		}
		active[key] = rule
		added = append(added, rule)
	}
	for _, rule := range oldRules {
		if wanted[rule.String()] {
			continue
		}
		if err := del(&rule); err != nil && !errors.Is(err, unix.ESRCH) && !errors.Is(err, unix.ENOENT) {
			return fmt.Errorf("failed to remove policy rule %s: %w", rule.String(), err)
		}
		delete(active, rule.String())
		removed = append(removed, rule)
	}
	return nil
}

func (t *tun) removeRoutes(routes []Route, rl *config.Reload) {
	for _, r := range routes {
		if !r.Install {
			continue
		}

		dr := &net.IPNet{
			IP:   r.Cidr.Masked().Addr().AsSlice(),
			Mask: net.CIDRMask(r.Cidr.Bits(), r.Cidr.Addr().BitLen()),
		}

		nr := netlink.Route{
			LinkIndex: t.deviceIndex,
			Dst:       dr,
			MTU:       r.MTU,
			AdvMSS:    t.advMSS(r),
			Scope:     unix.RT_SCOPE_LINK,
			Table:     r.Table,
		}

		if r.Metric > 0 {
			nr.Priority = r.Metric
		}

		err := netlink.RouteDel(&nr)
		if errors.Is(err, unix.ESRCH) {
			// Already gone, which is what we wanted
			t.l.Info("Route was already removed", "route", r)
		} else if err != nil {
			t.l.Error("Failed to remove route", "error", err, "route", r)
			rl.Failed()
		} else {
			t.l.Info("Removed route", "route", r)
		}
	}
}

func (t *tun) Name() string {
	return t.Device
}

func (t *tun) advMSS(r Route) int {
	mtu := r.MTU
	if r.MTU == 0 {
		mtu = t.DefaultMTU
	}

	// We only need to set advmss if the route MTU does not match the device MTU
	if mtu != t.MaxMTU {
		return mtu - 40
	}
	return 0
}

// routeUpdateBatch caps how many system route updates are folded into one new route table
const routeUpdateBatch = 1024

func (t *tun) watchRoutes() {
	// Buffered so a burst of updates queues up while we apply the previous batch
	rch := make(chan netlink.RouteUpdate, routeUpdateBatch)
	doneChan := make(chan struct{})

	netlinkOptions := netlink.RouteSubscribeOptions{
		ReceiveBufferSize:      t.useSystemRoutesBufferSize,
		ReceiveBufferForceSize: t.useSystemRoutesBufferSize != 0,
		ErrorCallback:          func(e error) { t.l.Error("netlink error", "error", e) },
	}

	if err := netlink.RouteSubscribeWithOptions(rch, doneChan, netlinkOptions); err != nil {
		t.l.Error("failed to subscribe to system route changes", "error", err)
		return
	}

	t.routeChan = doneChan

	go func() {
		batch := make([]netlink.RouteUpdate, 0, routeUpdateBatch)
		for {
			select {
			case r, ok := <-rch:
				if !ok {
					// may be should do something here as
					// netlink stops sending updates
					return
				}

				// Take whatever else is already queued so a burst becomes a single new route table
				batch, ok = drainRouteUpdates(rch, append(batch[:0], r))
				t.updateRoutes(batch)
				if !ok {
					return
				}
			case <-doneChan:
				// netlink.RouteSubscriber will close the rch for us
				return
			}
		}
	}()
}

// drainRouteUpdates appends updates already queued on rch to batch, without blocking, until rch is empty or batch
// holds routeUpdateBatch updates. It returns false if rch was closed.
func drainRouteUpdates(rch <-chan netlink.RouteUpdate, batch []netlink.RouteUpdate) ([]netlink.RouteUpdate, bool) {
	for len(batch) < routeUpdateBatch {
		select {
		case r, ok := <-rch:
			if !ok {
				return batch, false
			}
			batch = append(batch, r)
		default:
			return batch, true
		}
	}
	return batch, true
}

func (t *tun) isGatewayInVpnNetworks(gwAddr netip.Addr) bool {
	withinNetworks := false
	for i := range t.vpnNetworks {
		if t.vpnNetworks[i].Contains(gwAddr) {
			withinNetworks = true
			break
		}
	}

	return withinNetworks
}

func (t *tun) getGatewaysFromRoute(r *netlink.Route, linkIndex int) routing.Gateways {
	var gateways routing.Gateways

	// If this route is relevant to our interface and there is a gateway then add it
	if r.LinkIndex == linkIndex {
		gwAddr, ok := getGatewayAddr(r.Gw, r.Via)
		if ok {
			if t.isGatewayInVpnNetworks(gwAddr) {
				gateways = append(gateways, routing.NewGateway(gwAddr, 1))
			} else {
				// Gateway isn't in our overlay network, ignore
				t.l.Debug("Ignoring route update, gateway is not in our network", "route", r)
			}
		} else {
			t.l.Debug("Ignoring route update, invalid gateway or via address", "route", r)
		}
	}

	for _, p := range r.MultiPath {
		// If this route is relevant to our interface and there is a gateway then add it
		if p.LinkIndex == linkIndex {
			gwAddr, ok := getGatewayAddr(p.Gw, p.Via)
			if ok {
				if t.isGatewayInVpnNetworks(gwAddr) {
					gateways = append(gateways, routing.NewGateway(gwAddr, p.Hops+1))
				} else {
					// Gateway isn't in our overlay network, ignore
					t.l.Debug("Ignoring route update, gateway is not in our network", "route", r)
				}
			} else {
				t.l.Debug("Ignoring route update, invalid gateway or via address", "route", r)
			}
		}
	}

	routing.CalculateBucketsForGateways(gateways)
	return gateways
}

func getGatewayAddr(gw net.IP, via netlink.Destination) (netip.Addr, bool) {
	// Try to use the old RTA_GATEWAY first
	gwAddr, ok := netip.AddrFromSlice(gw)
	if !ok {
		// Fallback to the new RTA_VIA
		rVia, ok := via.(*netlink.Via)
		if ok {
			gwAddr, ok = netip.AddrFromSlice(rVia.Addr)
		}
	}

	if gwAddr.IsValid() {
		gwAddr = gwAddr.Unmap()
		return gwAddr, true
	}

	return netip.Addr{}, false
}

// updateRoutes applies a batch of system route updates, in order, as a single new route table
func (t *tun) updateRoutes(updates []netlink.RouteUpdate) {
	link, err := netlink.LinkByName(t.Device)
	if err != nil {
		t.l.Error("Ignoring route updates: failed to get link by name", "deviceName", t.Device, "count", len(updates))
		return
	}
	linkIndex := link.Attrs().Index

	t.routesFromSystemLock.Lock()
	defer t.routesFromSystemLock.Unlock()

	var tx *bart.Txn[routing.Gateways]
	for i := range updates {
		r := &updates[i]
		gateways := t.getGatewaysFromRoute(&r.Route, linkIndex)
		if len(gateways) == 0 {
			// No gateways relevant to our network, no routing changes required.
			t.l.Debug("Ignoring route update, no gateways", "route", r)
			continue
		}

		if r.Dst == nil {
			t.l.Debug("Ignoring route update, no destination address", "route", r)
			continue
		}

		dstAddr, ok := netip.AddrFromSlice(r.Dst.IP)
		if !ok {
			t.l.Debug("Ignoring route update, invalid destination address", "route", r)
			continue
		}

		ones, _ := r.Dst.Mask.Size()
		dst := netip.PrefixFrom(dstAddr, ones)

		if tx == nil {
			tx = t.routeTree.Load().Txn()
		}

		if r.Type == unix.RTM_NEWROUTE {
			t.l.Info("Adding route", "destination", dst, "via", gateways)
			t.routesFromSystem[dst] = gateways
			tx.Insert(dst, gateways)
		} else {
			t.l.Info("Removing route", "destination", dst, "via", gateways)
			delete(t.routesFromSystem, dst)
			tx.Delete(dst)
		}
	}

	if tx != nil {
		t.routeTree.Store(tx.Commit())
	}
}

// Shutdown wakes the tun readers without releasing their fds, Close releases them
func (t *tun) Shutdown() error {
	return t.readers.Shutdown()
}

func (t *tun) Close() error {
	t.closeLock.Lock()
	defer t.closeLock.Unlock()
	for _, rule := range t.policyRules {
		if err := netlink.RuleDel(&rule); err != nil && !errors.Is(err, unix.ESRCH) {
			t.l.Warn("Failed to remove policy rule", "error", err, "rule", rule.String())
		}
	}
	t.policyRules = nil
	if err := t.syncPolicyRoutes(nil, netlink.RouteAdd, netlink.RouteDel); err != nil {
		t.l.Warn("Failed to remove overlay policy routes", "error", err)
	}

	if t.routeChan != nil {
		close(t.routeChan)
		t.routeChan = nil
	}

	if t.ioctlFd > 0 {
		_ = unix.Close(int(t.ioctlFd))
		t.ioctlFd = 0
	}

	return t.readers.Close()
}
