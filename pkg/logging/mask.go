// Package logging provides a log/slog JSON logger that deterministically masks
// subscriber identifiers (IMSI, MSISDN) and credentials before they are written.
package logging

import (
	"regexp"
	"strings"
)

// Redacted is the placeholder written in place of secret values.
const Redacted = "***"

const imsiKeep = 5 // MCC (3) + 2-digit MNC

var (
	reURLCreds = regexp.MustCompile(`(://)[^/\s:@]+:[^/\s@]*@`)
	reAuthz    = regexp.MustCompile(`(?i)\b(bearer|basic)\s+[A-Za-z0-9._~+/=-]+`)
	reSecretKV = regexp.MustCompile(`(?i)\b(password|passwd|secret|token|api[_-]?key|dsn|credentials?)(["']?\s*[:=]\s*)("[^"]*"|'[^']*'|[^\s,;]+)`)
	reIMSI     = regexp.MustCompile(`\b\d{14,15}\b`)
	reMSISDN   = regexp.MustCompile(`\+\d{8,15}\b|\b\d{11,13}\b`)
)

// MaskIMSI preserves the MCC/MNC prefix and masks the MSIN, keeping length.
func MaskIMSI(s string) string {
	if len(s) <= imsiKeep {
		return strings.Repeat("*", len(s))
	}
	return s[:imsiKeep] + strings.Repeat("*", len(s)-imsiKeep)
}

// MaskMSISDN preserves a leading '+' and the first three digits (country code
// prefix) and masks the rest, keeping length.
func MaskMSISDN(s string) string {
	prefix := ""
	if strings.HasPrefix(s, "+") {
		prefix, s = "+", s[1:]
	}
	if len(s) <= 3 {
		return prefix + strings.Repeat("*", len(s))
	}
	return prefix + s[:3] + strings.Repeat("*", len(s)-3)
}

// MaskSecret replaces any non-empty secret with a fixed placeholder.
func MaskSecret(s string) string {
	if s == "" {
		return ""
	}
	return Redacted
}

// Redact scrubs credentials, IMSI-like and MSISDN-like digit runs from free text.
func Redact(s string) string {
	s = reURLCreds.ReplaceAllString(s, "${1}"+Redacted+"@")
	s = reAuthz.ReplaceAllString(s, "$1 "+Redacted)
	s = reSecretKV.ReplaceAllString(s, "$1$2"+Redacted)
	s = reIMSI.ReplaceAllStringFunc(s, MaskIMSI)
	return reMSISDN.ReplaceAllStringFunc(s, MaskMSISDN)
}

// keyKind classifies an attribute key by name.
func keyKind(key string) func(string) string {
	k := strings.ToLower(key)
	switch {
	case strings.Contains(k, "imsi"):
		return MaskIMSI
	case strings.Contains(k, "msisdn"):
		return MaskMSISDN
	}
	for _, w := range []string{"password", "passwd", "secret", "token", "authorization", "api_key", "apikey", "api-key", "dsn", "credential", "cookie"} {
		if strings.Contains(k, w) {
			return MaskSecret
		}
	}
	return nil
}
