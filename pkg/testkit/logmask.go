package testkit

import (
	"bytes"
	"errors"
	"io"
	"log/slog"
	"strings"
)

// Test-only sensitive values (documentation ranges and test PLMNs). They are
// exported so daemons can seed their own scenarios with the same data.
const (
	SampleIMSI     = "001010123456789"
	SampleMSISDN   = "+15550123456"
	SamplePassword = "hunter2-testpw"
	SampleToken    = "tok-0123456789abcdef"
	SampleDSNPass  = "pa55w0rd-test"
)

// LeakMarkers returns the raw substrings that must never appear in log
// output: the full IMSI, its subscriber (MSIN) part, the MSISDN and secrets.
func LeakMarkers() []string {
	return []string{
		SampleIMSI, SampleIMSI[5:],
		SampleMSISDN, SampleMSISDN[4:],
		SamplePassword, SampleToken, SampleDSNPass,
	}
}

// AssertLogsMasked emits records through the logger built by newLogger using
// every common route (message text, attributes, groups, With, errors,
// credentials in URLs and headers) and fails if any raw IMSI, MSISDN or
// credential reaches the output, or if the records were dropped entirely.
func AssertLogsMasked(t T, newLogger func(io.Writer) *slog.Logger) {
	t.Helper()
	var buf bytes.Buffer
	l := newLogger(&buf)
	dsn := "postgres://demo:" + SampleDSNPass + "@192.0.2.1:5432/roaming"

	l.Info("attach request for imsi=" + SampleIMSI + " msisdn=" + SampleMSISDN)
	l.Info("lookup", "imsi", SampleIMSI, "msisdn", SampleMSISDN, "subscriber", SampleIMSI)
	l.Info("lookup grouped", slog.Group("sub", slog.String("imsi", SampleIMSI), slog.String("msisdn", SampleMSISDN)))
	l.With("imsi", SampleIMSI).Info("bound attribute")
	l.Error("db failure", "err", errors.New("dial "+dsn))
	l.Info("config source", "dsn", dsn, "url", dsn)
	l.Warn("auth failed password="+SamplePassword+" header=Bearer "+SampleToken, "authorization", "Bearer "+SampleToken, "password", SamplePassword)

	out := buf.String()
	if strings.Count(out, "\n") < 7 {
		t.Errorf("testkit: logger emitted fewer records than written (is the level too high?):\n%s", out)
	}
	AssertNoLeak(t, out, LeakMarkers()...)
}

// AssertNoLeak fails if any of secrets appears in output. The offending
// secret is reported without echoing the surrounding log content.
func AssertNoLeak(t T, output string, secrets ...string) {
	t.Helper()
	for _, s := range secrets {
		if s != "" && strings.Contains(output, s) {
			t.Errorf("testkit: log output leaks sensitive value %q", s)
		}
	}
}
