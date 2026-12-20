package webui

import "regexp"

var (
	reURLCreds = regexp.MustCompile(`(://)[^/\s:@]+:[^/\s@]*@`)
	reAuthz    = regexp.MustCompile(`(?i)\b(bearer|basic)\s+[A-Za-z0-9._~+/=-]+`)
	reSecretKV = regexp.MustCompile(`(?i)\b(password|passwd|secret|token|api[_-]?key|dsn)(["']?\s*[:=]\s*)("[^"]*"|'[^']*'|[^\s,;]+)`)
	reIMSI     = regexp.MustCompile(`\b(\d{5})\d{9,10}\b`)
)

// Redact removes credentials (URL userinfo, Authorization values,
// password/token/secret/dsn assignments) and masks IMSI-like digit runs in
// free text. It is applied to every error, diff line and audit summary that
// leaves the server.
func Redact(s string) string {
	s = reURLCreds.ReplaceAllString(s, "${1}***@")
	s = reAuthz.ReplaceAllString(s, "$1 ***")
	s = reSecretKV.ReplaceAllString(s, "$1$2***")
	return reIMSI.ReplaceAllString(s, "${1}**********")
}

// MaskIMSI keeps only the MCC/MNC-length prefix of an IMSI.
func MaskIMSI(s string) string {
	if len(s) <= 5 {
		return s
	}
	return s[:5] + "***"
}
