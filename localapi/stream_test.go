//go:build !windows

package localapi

import (
	"context"
	"errors"
	"io"
	"testing"
	"time"

	"github.com/slackhq/nebula/commands"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// streamRegistry has a command that emits its operands and ends with a refusal, and one that
// emits once and waits to be told to stop, reporting that it was on ended.
func streamRegistry() (reg *commands.Registry, ended chan struct{}) {
	ended = make(chan struct{})
	reg = basicRegistry()
	text := commands.Typed(func(s string, w io.Writer) error {
		_, err := io.WriteString(w, s+"\n")
		return err
	})
	reg.Register(&commands.Command{
		Name: "count",
		Text: text,
		Stream: func(ctx context.Context, fs any, a []string, emit func(any) error) (commands.Result, error) {
			for _, s := range a {
				if err := emit(s); err != nil {
					return commands.Result{}, err
				}
			}
			return commands.Failed("out of numbers"), nil
		},
	})
	reg.Register(&commands.Command{
		Name: "watch",
		Text: text,
		Stream: func(ctx context.Context, fs any, a []string, emit func(any) error) (commands.Result, error) {
			defer close(ended)
			if err := emit("watching"); err != nil {
				return commands.Result{}, err
			}
			<-ctx.Done()
			return commands.Nothing(), nil
		},
	})
	return reg, ended
}

func TestStreamInvokeLine(t *testing.T) {
	reg, _ := streamRegistry()
	_, path := serve(t, reg)
	var refused *DaemonError

	var events lockedBuffer
	client := &Client{Path: path, Stream: &events}
	out, err := client.InvokeLine([]string{"count", "one", "two"}, "nebula ctl", io.Discard)
	require.ErrorAs(t, err, &refused)
	assert.Contains(t, refused.Msg, "out of numbers")
	assert.Empty(t, out)
	assert.Equal(t, "one\ntwo\n", events.String())

	events = lockedBuffer{}
	out, err = client.InvokeLine([]string{"count", "-json", "one"}, "nebula ctl", io.Discard)
	require.ErrorAs(t, err, &refused)
	assert.JSONEq(t, `{"ok":false,"reason":"out of numbers"}`, out)
	assert.Equal(t, "\"one\"\n", events.String())

	// An ordinary command is unaffected by asking for a stream
	res, err := client.InvokeStream("echo", nil, []string{"a"}, "", nil)
	require.NoError(t, err)
	assert.Equal(t, "[a]", textOf(res))

	_, err = (&Client{Path: path}).InvokeLine([]string{"count"}, "nebula ctl", io.Discard)
	require.ErrorContains(t, err, "does not support")

	// A client that never asked for a stream would take the first event for the answer
	res, err = client.Invoke("count", nil, []string{"one"}, "")
	require.NoError(t, err)
	assert.Contains(t, res.Error, "streams its output")
	assert.Empty(t, res.Result)
}

func requireEnded(t *testing.T, ended chan struct{}) {
	t.Helper()
	select {
	case <-ended:
	case <-time.After(5 * time.Second):
		t.Fatal("the stream was still running")
	}
}

func TestStreamEndsWhenTheClientLeaves(t *testing.T) {
	reg, ended := streamRegistry()
	_, path := serve(t, reg)

	bye := errors.New("bye")
	_, err := (&Client{Path: path}).InvokeStream("watch", nil, nil, "", func(*Response) error { return bye })
	require.ErrorIs(t, err, bye)
	requireEnded(t, ended)
}

// TestStreamEndsWithTheServer also has the client wait past its Timeout: a quiet stream is not
// a stalled daemon.
func TestStreamEndsWithTheServer(t *testing.T) {
	reg, ended := streamRegistry()
	s, path := serve(t, reg)

	started := make(chan struct{})
	done := make(chan error, 1)
	go func() {
		client := &Client{Path: path, Timeout: 500 * time.Millisecond}
		_, err := client.InvokeStream("watch", nil, nil, "", func(*Response) error { close(started); return nil })
		done <- err
	}()

	<-started
	select {
	case err := <-done:
		t.Fatalf("a quiet stream was given up on: %v", err)
	case <-time.After(time.Second):
	}

	s.Stop()
	requireEnded(t, ended)
	require.NoError(t, <-done)
}
