package logging

import (
	"bytes"
	"context"
	"log/slog"
	"net/netip"
	"slices"
	"sync"
	"sync/atomic"
	"time"
)

// Tap lets a subscriber watch a logger's records live, whatever level the logger is set to.
// Wrap a handler with Tap.Handler and every logger derived from it can be watched.
//
// While anyone is subscribed the logger reports every level as enabled, so call sites build
// records they would otherwise skip. Records below the wrapped handler's own level still
// never reach it, so the log itself does not change.
type Tap struct {
	mu   sync.Mutex
	subs atomic.Pointer[[]*Subscription] // copied on write, nil when nobody is subscribed
}

// Event is one record, rendered when it was logged: attribute values may point at packet
// buffers that are reused as soon as the log call returns.
type Event struct {
	Msg  string
	Text string // as slog's text handler writes it, without the newline
	JSON []byte // as slog's json handler writes it, without the newline
}

func (e Event) MarshalJSON() ([]byte, error) { return e.JSON, nil }

// Subscription receives the records its match function accepted.
type Subscription struct {
	tap     *Tap
	match   func([]slog.Attr) bool
	events  chan Event
	dropped atomic.Uint64
	hosts   atomic.Pointer[[]netip.Addr] // see Narrow, nil for all
}

// Subscribe starts delivering the records match accepts. match gets all of a record's
// attributes, the ones bound with With included. It runs on the logging goroutine, which may
// be a packet reader or hold locks, so it must be quick and must not log or take locks that
// are held while logging.
//
// Up to buffer events wait to be read, more are dropped and counted. Close the subscription
// when done, a live one makes logging more expensive for the whole process.
func (t *Tap) Subscribe(match func([]slog.Attr) bool, buffer int) *Subscription {
	s := &Subscription{tap: t, match: match, events: make(chan Event, buffer)}

	t.mu.Lock()
	defer t.mu.Unlock()
	var subs []*Subscription
	if cur := t.subs.Load(); cur != nil {
		subs = slices.Clone(*cur)
	}
	subs = append(subs, s)
	t.subs.Store(&subs)
	return s
}

// Close stops delivery. Events is not closed, a record may still be on its way in.
func (s *Subscription) Close() {
	s.tap.mu.Lock()
	defer s.tap.mu.Unlock()
	cur := s.tap.subs.Load()
	if cur == nil {
		return
	}
	subs := slices.DeleteFunc(slices.Clone(*cur), func(o *Subscription) bool { return o == s })
	if len(subs) == 0 {
		s.tap.subs.Store(nil)
		return
	}
	s.tap.subs.Store(&subs)
}

// Narrow says the subscriber only wants records about the hosts with these vpn addrs from
// call sites that check EnabledFor. It saves those sites from building records that match
// would turn down, match still decides on the ones that are built. It can be called again
// to replace the addresses.
func (s *Subscription) Narrow(vpnAddrs []netip.Addr) {
	vpnAddrs = slices.Clone(vpnAddrs)
	s.hosts.Store(&vpnAddrs)
}

// Events is where matching records arrive.
func (s *Subscription) Events() <-chan Event { return s.events }

// TakeDropped returns how many events were dropped since the last call.
func (s *Subscription) TakeDropped() uint64 { return s.dropped.Swap(0) }

func (s *Subscription) deliver(e Event) {
	select {
	case s.events <- e:
	default:
		s.dropped.Add(1)
	}
}

// EnabledFor is l.Enabled for a record about the host with vpnAddrs. While a Tap has
// subscribers it is false where the log itself does not want the record and none of them are
// interested in the host.
//
// It is for records that are logged often enough for their cost to matter. Do not use it for
// one that is also about something else, a second host or an underlay address: a subscriber
// interested in that would miss it.
func EnabledFor(l *slog.Logger, level slog.Level, vpnAddrs ...netip.Addr) bool {
	if !l.Enabled(context.Background(), level) {
		return false
	}
	h, ok := l.Handler().(*tapHandler)
	if !ok || h.inner.Enabled(context.Background(), level) {
		return true
	}

	subs := h.tap.subs.Load()
	if subs == nil {
		return false
	}
	for _, s := range *subs {
		hosts := s.hosts.Load()
		if hosts == nil {
			return true
		}
		for _, a := range vpnAddrs {
			if slices.Contains(*hosts, a) {
				return true
			}
		}
	}
	return false
}

// NewEvent renders an event that did not come from a logger, for a subscriber to add its own
// to the ones it received.
func NewEvent(level slog.Level, msg string, args ...any) Event {
	r := slog.NewRecord(time.Now(), level, msg, 0)
	r.Add(args...)
	return renderEvent(nil, r)
}

// Handler returns h with the tap in front of it.
func (t *Tap) Handler(h slog.Handler) slog.Handler {
	return &tapHandler{tap: t, inner: h}
}

// tapScope is one With or WithGroup on the way to a derived logger. A logger can be derived
// long before anyone subscribes, so the tap keeps its own record of them to replay.
type tapScope struct {
	parent *tapScope
	group  string // set for WithGroup, attrs otherwise
	attrs  []slog.Attr
}

func (s *tapScope) apply(h slog.Handler) slog.Handler {
	if s == nil {
		return h
	}
	h = s.parent.apply(h)
	if s.group != "" {
		return h.WithGroup(s.group)
	}
	return h.WithAttrs(s.attrs)
}

type tapHandler struct {
	tap   *Tap
	inner slog.Handler
	scope *tapScope
}

func (h *tapHandler) Enabled(ctx context.Context, l slog.Level) bool {
	return h.inner.Enabled(ctx, l) || h.tap.subs.Load() != nil
}

func (h *tapHandler) Handle(ctx context.Context, r slog.Record) error {
	if subs := h.tap.subs.Load(); subs != nil {
		h.publish(*subs, r)
	}

	// Enabled may have said yes on the tap's behalf alone.
	if !h.inner.Enabled(ctx, r.Level) {
		return nil
	}
	return h.inner.Handle(ctx, r)
}

func (h *tapHandler) publish(subs []*Subscription, r slog.Record) {
	attrs := make([]slog.Attr, 0, 16)
	for s := h.scope; s != nil; s = s.parent {
		attrs = append(attrs, s.attrs...)
	}
	r.Attrs(func(a slog.Attr) bool {
		attrs = append(attrs, a)
		return true
	})

	var e Event
	rendered := false
	for _, s := range subs {
		if !s.match(attrs) {
			continue
		}
		if !rendered {
			e = renderEvent(h.scope, r)
			rendered = true
		}
		s.deliver(e)
	}
}

func (h *tapHandler) WithAttrs(attrs []slog.Attr) slog.Handler {
	if len(attrs) == 0 {
		return h
	}
	return &tapHandler{tap: h.tap, inner: h.inner.WithAttrs(attrs), scope: &tapScope{parent: h.scope, attrs: attrs}}
}

func (h *tapHandler) WithGroup(name string) slog.Handler {
	if name == "" {
		return h
	}
	return &tapHandler{tap: h.tap, inner: h.inner.WithGroup(name), scope: &tapScope{parent: h.scope, group: name}}
}

func renderEvent(scope *tapScope, r slog.Record) Event {
	opts := &slog.HandlerOptions{
		Level: LevelTrace,
		ReplaceAttr: func(groups []string, a slog.Attr) slog.Attr {
			// slog has no name for trace and would print DEBUG-4
			if len(groups) == 0 && a.Key == slog.LevelKey {
				if l, ok := a.Value.Any().(slog.Level); ok && l <= LevelTrace {
					a.Value = slog.StringValue("TRACE")
				}
			}
			return a
		},
	}

	var text, js bytes.Buffer
	_ = scope.apply(slog.NewTextHandler(&text, opts)).Handle(context.Background(), r)
	_ = scope.apply(slog.NewJSONHandler(&js, opts)).Handle(context.Background(), r)
	return Event{
		Msg:  r.Message,
		Text: string(bytes.TrimSuffix(text.Bytes(), []byte("\n"))),
		JSON: bytes.TrimSuffix(js.Bytes(), []byte("\n")),
	}
}
