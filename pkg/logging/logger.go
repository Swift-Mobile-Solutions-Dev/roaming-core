package logging

import (
	"encoding/json"
	"fmt"
	"io"
	"log/slog"
	"strings"
)

// Options configures New.
type Options struct {
	// Level is the initial level (default info). Adjust live via Logger.SetLevel.
	Level slog.Level
	// AddSource adds source file:line to records.
	AddSource bool
}

// Logger bundles a masking slog.Logger with its live-adjustable level.
type Logger struct {
	*slog.Logger
	level *slog.LevelVar
}

// New returns a JSON logger writing to w that masks PII in every message,
// attribute key/value and error.
func New(w io.Writer, opts Options) *Logger {
	lv := new(slog.LevelVar)
	lv.Set(opts.Level)
	h := slog.NewJSONHandler(w, &slog.HandlerOptions{
		Level:       lv,
		AddSource:   opts.AddSource,
		ReplaceAttr: replaceAttr,
	})
	return &Logger{Logger: slog.New(h), level: lv}
}

// SetLevel changes the minimum level at runtime; safe for concurrent use.
func (l *Logger) SetLevel(lv slog.Level) { l.level.Set(lv) }

// Level returns the current minimum level.
func (l *Logger) Level() slog.Level { return l.level.Level() }

// SetLevelString parses and applies a textual level (debug, info, warn, error).
func (l *Logger) SetLevelString(s string) error {
	lv, err := ParseLevel(s)
	if err != nil {
		return err
	}
	l.SetLevel(lv)
	return nil
}

// ParseLevel parses debug|info|warn|warning|error (case-insensitive).
func ParseLevel(s string) (slog.Level, error) {
	switch strings.ToLower(strings.TrimSpace(s)) {
	case "debug":
		return slog.LevelDebug, nil
	case "", "info":
		return slog.LevelInfo, nil
	case "warn", "warning":
		return slog.LevelWarn, nil
	case "error":
		return slog.LevelError, nil
	}
	return 0, fmt.Errorf("logging: unknown level %q", s)
}

func replaceAttr(_ []string, a slog.Attr) slog.Attr {
	a.Value = a.Value.Resolve()
	if a.Key == slog.TimeKey || a.Key == slog.LevelKey || a.Key == slog.SourceKey {
		return a
	}
	if mask := keyKind(a.Key); mask != nil {
		a.Value = slog.StringValue(mask(valueString(a.Value)))
		return a
	}
	switch a.Value.Kind() {
	case slog.KindString:
		a.Value = slog.StringValue(Redact(a.Value.String()))
	case slog.KindAny:
		a.Value = anyValue(a.Value.Any())
	}
	return a
}

func valueString(v slog.Value) string {
	if v.Kind() == slog.KindAny {
		if e, ok := v.Any().(error); ok {
			return e.Error()
		}
	}
	return v.String()
}

// anyValue redacts errors, Stringers and JSON-marshalable values.
func anyValue(x any) slog.Value {
	switch t := x.(type) {
	case nil:
		return slog.AnyValue(nil)
	case error:
		return slog.StringValue(Redact(t.Error()))
	case fmt.Stringer:
		return slog.StringValue(Redact(t.String()))
	}
	b, err := json.Marshal(x)
	if err != nil {
		return slog.StringValue(Redact(fmt.Sprint(x)))
	}
	if r := Redact(string(b)); r != string(b) {
		return slog.StringValue(r)
	}
	return slog.AnyValue(x)
}
