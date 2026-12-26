// Package envdoc reads a decrypted .env document into ordered rows for
// display. Values are kept exactly as written, matching EnvSetter, which
// passes everything after the first '=' through unchanged.
package envdoc

import "strings"

// Var is one KEY=value line.
type Var struct {
	Key   string
	Value string
	Line  int
}

// Parse returns the variables in file order. ok is false when any non-blank,
// non-comment line is not KEY=value, in which case the document should be
// shown as raw text instead.
func Parse(plain []byte) (vars []Var, ok bool) {
	text := strings.ReplaceAll(string(plain), "\r\n", "\n")
	for i, line := range strings.Split(text, "\n") {
		trimmed := strings.TrimSpace(line)
		if trimmed == "" || strings.HasPrefix(trimmed, "#") {
			continue
		}
		trimmed = strings.TrimPrefix(trimmed, "export ")
		name, value, found := strings.Cut(trimmed, "=")
		name = strings.TrimSpace(name)
		if !found || name == "" || strings.ContainsAny(name, " \t") {
			return nil, false
		}
		vars = append(vars, Var{Key: name, Value: value, Line: i + 1})
	}
	return vars, true
}

// ExportLine renders a variable as a POSIX shell export with single quotes.
func ExportLine(v Var) string {
	return "export " + v.Key + "='" + strings.ReplaceAll(Unquote(v.Value), "'", `'\''`) + "'"
}

// Unquote removes one pair of matching surrounding quotes, if present.
func Unquote(s string) string {
	if len(s) >= 2 && (s[0] == '"' || s[0] == '\'') && s[len(s)-1] == s[0] {
		return s[1 : len(s)-1]
	}
	return s
}
