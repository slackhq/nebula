package nebula

import (
	"bytes"
	"crypto/rand"
	"net/netip"
	"sync"
	"sync/atomic"

	"github.com/slackhq/nebula/header"
)

const legacyTestEchoLimit = 16

var (
	awaitingMixedHandshake = &relayReturnPath{}
	awaitingRelayTraffic   = &relayReturnPath{}
)

type relayReturnPath struct {
	direct        netip.AddrPort
	selectedRelay atomic.Pointer[netip.Addr]
	mu            sync.Mutex
	seenRelay     netip.Addr
	pendingDirect bool
	probedRelay   netip.Addr
	challenge     [legacyTestEchoLimit]byte
	relayAnswered bool
}

func (h *HostInfo) nativeReturnPath() *relayReturnPath {
	path := h.returnPath.Load()
	if path == nil || !path.direct.IsValid() || path.direct != h.GetRemote() {
		return nil
	}
	return path
}

func (h *HostInfo) reportedRemote() netip.AddrPort {
	if path := h.nativeReturnPath(); path != nil && path.selectedRelay.Load() != nil {
		return netip.AddrPort{}
	}
	return h.GetRemote()
}

func (h *HostInfo) observeRelayedData(via ViaSender) {
	path := h.returnPath.Load()
	if path == nil || path == awaitingMixedHandshake || via.relay == nil {
		return
	}

	relay := via.relayHI.vpnAddrs[0]
	if path == awaitingRelayTraffic {
		addr := h.GetRemote()
		if !addr.IsValid() {
			return
		}
		first := &relayReturnPath{direct: addr, seenRelay: relay}
		if h.returnPath.CompareAndSwap(path, first) {
			return
		}
		path = h.nativeReturnPath()
	}
	if path != nil {
		path.mu.Lock()
		path.seenRelay = relay
		path.mu.Unlock()
	}
}

func (p *relayReturnPath) check() (netip.Addr, [legacyTestEchoLimit]byte) {
	p.mu.Lock()
	defer p.mu.Unlock()

	candidate := p.seenRelay
	if candidate.IsValid() && p.pendingDirect && p.relayAnswered && candidate == p.probedRelay {
		if selected := p.selectedRelay.Load(); selected == nil || *selected != candidate {
			p.selectedRelay.Store(&candidate)
		}
	} else {
		p.selectedRelay.Store(nil)
	}
	p.pendingDirect = candidate.IsValid()
	p.probedRelay = candidate
	p.relayAnswered = false
	p.seenRelay = netip.Addr{}
	if candidate.IsValid() {
		rand.Read(p.challenge[:])
	}
	return candidate, p.challenge
}

func (f *Interface) checkReturnPath(h *HostInfo, nb, out []byte) {
	path := h.nativeReturnPath()
	if path == nil {
		return
	}
	relayIP, challenge := path.check()
	if !relayIP.IsValid() {
		return
	}
	f.sendTo(header.Test, header.TestRequest, h.ConnectionState, h, path.direct, nil, nb, out)

	via, relay, err := f.hostMap.QueryVpnAddrsRelayFor(h.vpnAddrs, relayIP)
	if err != nil {
		path.mu.Lock()
		path.probedRelay = netip.Addr{}
		path.mu.Unlock()
		return
	}
	f.messageMetrics.Tx(header.Test, header.TestRequest, 1)
	f.sendOnRoute(header.Test, header.TestRequest, h.ConnectionState, h, netip.AddrPort{}, via, relay, challenge[:], nb, out, 0)
}

func (f *Interface) returnRelay(h *HostInfo) (*HostInfo, *Relay) {
	path := h.nativeReturnPath()
	if path == nil {
		return nil, nil
	}
	selected := path.selectedRelay.Load()
	if selected == nil {
		return nil, nil
	}
	host, relay, err := f.hostMap.QueryVpnAddrsRelayFor(h.vpnAddrs, *selected)
	if err == nil {
		return host, relay
	}
	path.selectedRelay.CompareAndSwap(selected, nil)
	return nil, nil
}

func (h *HostInfo) observeReturnReply(via ViaSender, reply []byte, allow *RemoteAllowList) bool {
	path := h.nativeReturnPath()
	if path == nil || !via.IsRelayed && !allow.AllowAll(h.vpnAddrs, via.UdpAddr.Addr()) {
		return false
	}
	path.mu.Lock()
	defer path.mu.Unlock()
	if len(reply) != 0 {
		if path.probedRelay.IsValid() && bytes.Equal(reply, path.challenge[:]) {
			path.relayAnswered = true
			return true
		}
		return false
	}
	if !path.pendingDirect || via.IsRelayed || via.UdpAddr != path.direct {
		return false
	}
	path.pendingDirect = false
	path.selectedRelay.Store(nil)
	return true
}
