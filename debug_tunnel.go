package nebula

import (
	"context"
	"flag"
	"io"
	"log/slog"
	"net/netip"
	"slices"
	"sync"
	"time"

	"github.com/slackhq/nebula/commands"
	"github.com/slackhq/nebula/header"
	"github.com/slackhq/nebula/logging"
)

const (
	// debugEventBuffer is how many events a debug client may fall behind by before it misses some.
	debugEventBuffer = 1024

	// debugDefaultDuration is how long debug runs unless told otherwise. There is always a
	// limit, so one that was forgotten about does not keep logging expensive.
	debugDefaultDuration = 30 * time.Second

	// msgTestReplyReceived is logged for every test reply, debug -ping ends on it.
	msgTestReplyReceived = "Test reply received"
)

type debugFlags struct {
	Ping     bool
	Duration time.Duration
}

func debugCommand(tap *logging.Tap, f *Interface) *commands.Command {
	return commands.FlaggedStream(&commands.Command{
		Name:             commands.Debug,
		ShortDescription: "Streams live debug events about the host with the provided vpn addr",
		Help:             "Prints everything nebula logs about the host, down to trace level, without changing the log level. Stops after -duration, or when interrupted. Nebula does extra logging work for every host while this runs, which can slow down a busy node.",
		Text: commands.Typed(func(e logging.Event, w io.Writer) error {
			_, err := io.WriteString(w, e.Text+"\n")
			return err
		}),
	}, func(fl *flag.FlagSet, s *debugFlags) {
		fl.BoolVar(&s.Ping, "ping", false, "sends the host a test packet, starting a handshake if there is no tunnel, and exits once a reply arrives; fails if none does within -duration")
		fl.DurationVar(&s.Duration, "duration", debugDefaultDuration, "stops after this long, 5m for example")
	}, func(ctx context.Context, s *debugFlags, a []string, emit func(any) error) (commands.Result, error) {
		return runDebug(ctx, tap, f, s, a, emit)
	})
}

func runDebug(ctx context.Context, tap *logging.Tap, f *Interface, flags *debugFlags, a []string, emit func(any) error) (commands.Result, error) {
	vpnAddr, res, ok := vpnAddrOperand(a, "vpn addr")
	if !ok {
		return res, nil
	}
	if f.myVpnAddrsTable.Contains(vpnAddr) {
		return commands.Failed("%s is this node's own vpn addr", vpnAddr), nil
	}
	if flags.Duration <= 0 {
		return commands.Failed("-duration must be greater than 0"), nil
	}

	timeout := time.NewTimer(flags.Duration)
	defer timeout.Stop()

	// Subscribed before looking at the current state, so nothing falls between the two.
	match := newHostMatcher(vpnAddr)
	sub := tap.Subscribe(match.match, debugEventBuffer)
	defer sub.Close()

	start := debugStartEvent(f, vpnAddr, match)
	sub.Narrow(match.hosts())
	if err := emit(start); err != nil {
		return commands.Result{}, err
	}

	if flags.Ping {
		if err := emit(logging.NewEvent(slog.LevelInfo, "Sending test request", "vpnAddr", vpnAddr)); err != nil {
			return commands.Result{}, err
		}
		// Without a tunnel this starts the handshake and the packet goes out once it completes.
		f.SendMessageToVpnAddr(header.Test, header.TestRequest, vpnAddr, []byte{}, make([]byte, 12, 12), make([]byte, mtu))
	}

	for {
		select {
		case e := <-sub.Events():
			if err := emit(e); err != nil {
				return commands.Result{}, err
			}
			if n := sub.TakeDropped(); n > 0 {
				if err := emit(logging.NewEvent(slog.LevelWarn, "Events were dropped, the client is not keeping up", "dropped", n)); err != nil {
					return commands.Result{}, err
				}
			}
			if flags.Ping && e.Msg == msgTestReplyReceived {
				return commands.Nothing(), nil
			}

		case <-timeout.C:
			if flags.Ping {
				return commands.Failed("No test reply from %s within %s", vpnAddr, flags.Duration), nil
			}
			return commands.Nothing(), emit(logging.NewEvent(slog.LevelInfo, "Stopping, use -duration to run for longer", "duration", flags.Duration.String()))

		case <-ctx.Done():
			return commands.Nothing(), nil
		}
	}
}

// debugStartEvent describes what we have with vpnAddr right now, and teaches match the
// host's other addresses.
func debugStartEvent(f *Interface, vpnAddr netip.Addr, match *hostMatcher) logging.Event {
	if hostinfo := f.hostMap.QueryVpnAddr(vpnAddr); hostinfo != nil {
		h := copyHostInfo(hostinfo, f.hostMap.GetPreferredRanges())
		match.learn(h.VpnAddrs, append(h.RemoteAddrs, h.CurrentRemote))
		return logging.NewEvent(slog.LevelInfo, "Tunnel exists",
			"vpnAddrs", h.VpnAddrs,
			"localIndex", h.LocalIndex,
			"remoteIndex", h.RemoteIndex,
			"currentRemote", h.CurrentRemote,
			"remoteAddrs", h.RemoteAddrs,
			"relays", h.CurrentRelaysToMe,
			"messageCounter", h.MessageCounter,
		)
	}

	if h := f.handshakeManager.copyPending(vpnAddr); h != nil {
		match.learn(h.VpnAddrs, h.RemoteAddrs)
		return logging.NewEvent(slog.LevelInfo, "Handshake in progress",
			"vpnAddrs", h.VpnAddrs,
			"localIndex", h.LocalIndex,
			"remoteAddrs", h.RemoteAddrs,
		)
	}

	return logging.NewEvent(slog.LevelInfo, "No tunnel", "vpnAddr", vpnAddr)
}

// hostMatcher picks out the log records that are about one host: those naming one of its vpn
// addrs, and those naming only an underlay address it is known to use. The latter are how
// packets we could not attribute to a host are logged, a handshake that failed or a
// recv_error.
type hostMatcher struct {
	mu       sync.Mutex
	vpnAddrs []netip.Addr
	remotes  map[netip.AddrPort]struct{}
}

func newHostMatcher(vpnAddr netip.Addr) *hostMatcher {
	return &hostMatcher{vpnAddrs: []netip.Addr{vpnAddr}, remotes: map[netip.AddrPort]struct{}{}}
}

func (hm *hostMatcher) learn(vpnAddrs []netip.Addr, remotes []netip.AddrPort) {
	hm.mu.Lock()
	defer hm.mu.Unlock()
	for _, a := range vpnAddrs {
		if !slices.Contains(hm.vpnAddrs, a) {
			hm.vpnAddrs = append(hm.vpnAddrs, a)
		}
	}
	hm.unlockedLearnRemotes(remotes)
}

// hosts returns every vpn addr the host is known by.
func (hm *hostMatcher) hosts() []netip.Addr {
	hm.mu.Lock()
	defer hm.mu.Unlock()
	return slices.Clone(hm.vpnAddrs)
}

func (hm *hostMatcher) unlockedLearnRemotes(remotes []netip.AddrPort) {
	for _, r := range remotes {
		if r.IsValid() {
			hm.remotes[r] = struct{}{}
		}
	}
}

// match is a logging.Tap match function. Its lock is only ever held for map lookups.
func (hm *hostMatcher) match(attrs []slog.Attr) bool {
	hm.mu.Lock()
	defer hm.mu.Unlock()

	var seen recordAddrs
	for _, a := range attrs {
		seen.add(a.Key, a.Value.Any())
	}

	isHost := func(a netip.Addr) bool { return slices.Contains(hm.vpnAddrs, a) }
	if slices.ContainsFunc(seen.subject, isHost) {
		// The record is about the host itself, so the underlay addresses in it are the host's.
		hm.unlockedLearnRemotes(seen.remotes)
		return true
	}
	if slices.ContainsFunc(seen.others, isHost) {
		return true
	}

	// A record that says which host it is about has been answered above, and an underlay
	// address in it may be a relay both hosts are reached through.
	if len(seen.subject) > 0 {
		return false
	}
	return slices.ContainsFunc(seen.remotes, func(r netip.AddrPort) bool {
		_, ok := hm.remotes[r]
		return ok
	})
}

// recordAddrs is every address in a log record.
type recordAddrs struct {
	subject []netip.Addr     // the host the record is about, from vpnAddr or vpnAddrs
	others  []netip.Addr     // any other vpn addr, the target of a relay for example
	remotes []netip.AddrPort // underlay addresses, other than those of a relay
}

func (r *recordAddrs) add(key string, v any) {
	switch t := v.(type) {
	case netip.Addr:
		r.addAddrs(key, t)
	case []netip.Addr:
		r.addAddrs(key, t...)
	case netip.AddrPort:
		r.remotes = append(r.remotes, t)
	case []netip.AddrPort:
		r.remotes = append(r.remotes, t...)
	case ViaSender:
		if !t.IsRelayed {
			r.remotes = append(r.remotes, t.UdpAddr)
		}
	case m:
		for k, v := range t {
			r.add(k, v)
		}
	}
}

func (r *recordAddrs) addAddrs(key string, addrs ...netip.Addr) {
	if key == "vpnAddr" || key == "vpnAddrs" {
		r.subject = append(r.subject, addrs...)
		return
	}
	r.others = append(r.others, addrs...)
}
