package logging

import (
	"bytes"
	"log/slog"
	"strings"
	"testing"
)

type mapConfig map[string]any

func (c mapConfig) GetString(key, def string) string {
	if v, ok := c[key].(string); ok {
		return v
	}
	return def
}

func (c mapConfig) GetBool(key string, def bool) bool {
	if v, ok := c[key].(bool); ok {
		return v
	}
	return def
}

func TestApplyConfigUpdatesAllFields(t *testing.T) {
	var out bytes.Buffer
	logger := NewLogger(&out)
	h := logger.Handler().(*Handler)

	err := ApplyConfig(logger, mapConfig{
		"logging.level":             "debug",
		"logging.format":            "json",
		"logging.disable_timestamp": true,
	})
	if err != nil {
		t.Fatalf("ApplyConfig returned unexpected error: %v", err)
	}
	if h.GetLevel() != slog.LevelDebug {
		t.Fatalf("level = %v, want %v", h.GetLevel(), slog.LevelDebug)
	}
	if h.GetFormat() != "json" {
		t.Fatalf("format = %q, want json", h.GetFormat())
	}
	logger.Debug("hello")
	if strings.Contains(out.String(), `"time"`) {
		t.Fatalf("expected timestamp to be disabled, got %q", out.String())
	}
	if !strings.Contains(out.String(), `"msg":"hello"`) {
		t.Fatalf("expected json output, got %q", out.String())
	}
}

func TestApplyConfigInvalidFormatDoesNotCommitLevel(t *testing.T) {
	var out bytes.Buffer
	logger := NewLogger(&out)
	h := logger.Handler().(*Handler)
	h.SetLevel(slog.LevelInfo)

	err := ApplyConfig(logger, mapConfig{
		"logging.level":             "debug",
		"logging.format":            "bogus",
		"logging.disable_timestamp": true,
	})
	if err == nil {
		t.Fatal("ApplyConfig returned nil error for unknown format")
	}
	if h.GetLevel() != slog.LevelInfo {
		t.Fatalf("level changed to %v despite failed reload, want %v", h.GetLevel(), slog.LevelInfo)
	}
	if h.GetFormat() != "text" {
		t.Fatalf("format changed to %q despite failed reload, want text", h.GetFormat())
	}
	logger.Debug("hidden")
	if out.Len() != 0 {
		t.Fatalf("debug log emitted after failed reload, got %q", out.String())
	}
}

func TestApplyConfigInvalidLevelLeavesSettingsUnchanged(t *testing.T) {
	var out bytes.Buffer
	logger := NewLogger(&out)
	h := logger.Handler().(*Handler)
	h.SetLevel(slog.LevelInfo)

	err := ApplyConfig(logger, mapConfig{
		"logging.level":  "verbose",
		"logging.format": "json",
	})
	if err == nil {
		t.Fatal("ApplyConfig returned nil error for unknown level")
	}
	if h.GetLevel() != slog.LevelInfo {
		t.Fatalf("level = %v, want %v", h.GetLevel(), slog.LevelInfo)
	}
	if h.GetFormat() != "text" {
		t.Fatalf("format = %q, want text", h.GetFormat())
	}
}
