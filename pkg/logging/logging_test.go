package logging

import (
	"bytes"
	"errors"
	"log/slog"
	"strings"
	"sync"
	"testing"
)

func TestMaskHelpers(t *testing.T) {
	if got := MaskIMSI("001010123456789"); got != "00101**********" {
		t.Errorf("imsi: %q", got)
	}
	if got := MaskMSISDN("+15550100123"); got != "+155********" {
		t.Errorf("msisdn: %q", got)
	}
	if MaskSecret("x") != Redacted || MaskSecret("") != "" {
		t.Error("secret")
	}
	if MaskIMSI("001010123456789") != MaskIMSI("001010123456789") {
		t.Error("not deterministic")
	}
}

func TestNoRawLeaks(t *testing.T) {
	var buf bytes.Buffer
	l := New(&buf, Options{Level: slog.LevelDebug})
	l.Info("attach imsi 001010123456789 msisdn +15550100123",
		"imsi", "001010123456789",
		"calling_msisdn", "15550100123",
		"password", "hunter2",
		"auth_token", "tok-abc123",
		"note", "dsn=postgres://user:s3cret@192.0.2.1/db and Bearer abc.def.ghi",
		"err", errors.New("failed for 999990123456789 password=topsecret"),
		slog.Group("g", slog.String("imsi", "999990123456789")),
		"obj", map[string]string{"x": "001010123456789"},
	)
	out := buf.String()
	for _, leak := range []string{"001010123456789", "999990123456789", "15550100123", "hunter2", "tok-abc123", "s3cret", "abc.def.ghi", "topsecret", "0123456789"} {
		if strings.Contains(out, leak) {
			t.Errorf("leaked %q in %s", leak, out)
		}
	}
	if !strings.Contains(out, "00101") {
		t.Errorf("MCC/MNC prefix lost: %s", out)
	}
}

func TestLiveLevel(t *testing.T) {
	var buf bytes.Buffer
	l := New(&buf, Options{})
	l.Debug("hidden")
	if buf.Len() != 0 {
		t.Fatal("debug should be suppressed")
	}
	if err := l.SetLevelString("debug"); err != nil {
		t.Fatal(err)
	}
	l.Debug("shown")
	if !strings.Contains(buf.String(), "shown") {
		t.Fatal("debug should be emitted after level change")
	}
	if l.SetLevelString("loud") == nil {
		t.Fatal("expected error")
	}
}

type syncBuf struct {
	mu sync.Mutex
	b  bytes.Buffer
}

func (s *syncBuf) Write(p []byte) (int, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.b.Write(p)
}

func TestConcurrentLevelChange(t *testing.T) {
	l := New(&syncBuf{}, Options{})
	var wg sync.WaitGroup
	for i := 0; i < 8; i++ {
		wg.Add(2)
		go func() { defer wg.Done(); l.SetLevel(slog.LevelWarn); l.SetLevel(slog.LevelDebug) }()
		go func() { defer wg.Done(); l.Info("x", "imsi", "001010123456789") }()
	}
	wg.Wait()
}
