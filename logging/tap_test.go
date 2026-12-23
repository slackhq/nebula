package logging

import (
	"bytes"
	"context"
	"encoding/json"
	"log/slog"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func hasAttr(key, value string) func([]slog.Attr) bool {
	return func(attrs []slog.Attr) bool {
		for _, a := range attrs {
			if a.Key == key && a.Value.String() == value {
				return true
			}
		}
		return false
	}
}

func TestTap(t *testing.T) {
	var log bytes.Buffer
	tap := &Tap{}
	l := slog.New(tap.Handler(NewHandler(&log)))
	// Derived before anyone subscribes, as nebula's are
	host := l.With("host", "a").WithGroup("g").With("x", 1)

	assert.False(t, l.Enabled(context.Background(), slog.LevelDebug))
	sub := tap.Subscribe(hasAttr("host", "a"), 2)
	assert.True(t, l.Enabled(context.Background(), LevelTrace))

	host.Debug("quiet", "y", 2)
	l.Debug("someone else", "host", "b")
	l.Log(context.Background(), LevelTrace, "bound on the record", "host", "a")
	assert.Empty(t, log.String(), "the log keeps its own level")

	e := <-sub.Events()
	assert.Equal(t, "quiet", e.Msg)
	assert.Contains(t, e.Text, "level=DEBUG msg=quiet host=a g.x=1 g.y=2")
	b, err := json.Marshal(e)
	require.NoError(t, err)
	var got map[string]any
	require.NoError(t, json.Unmarshal(b, &got))
	assert.Equal(t, map[string]any{"x": 1.0, "y": 2.0}, got["g"])

	e = <-sub.Events()
	assert.Contains(t, e.Text, "level=TRACE")
	assert.Empty(t, sub.Events())

	// Nobody reading never blocks the logger
	for range 5 {
		host.Info("loud")
	}
	assert.Equal(t, uint64(3), sub.TakeDropped())
	assert.Equal(t, uint64(0), sub.TakeDropped())
	assert.Equal(t, 5, bytes.Count(log.Bytes(), []byte("\n")))

	other := tap.Subscribe(hasAttr("host", "b"), 1)
	sub.Close()
	sub.Close()
	assert.True(t, l.Enabled(context.Background(), slog.LevelDebug))
	other.Close()
	assert.False(t, l.Enabled(context.Background(), slog.LevelDebug))
}
