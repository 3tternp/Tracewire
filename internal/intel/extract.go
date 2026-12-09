package intel

import (
	"net/netip"
	"regexp"
	"strings"
)

// IOC types.
const (
	TypeIP     = "ip"
	TypeDomain = "domain"
	TypeURL    = "url"
	TypeHash   = "hash"
	TypeEmail  = "email"
	TypeCVE    = "cve"
)

type IOC struct {
	Type  string `json:"type"`
	Value string `json:"value"`
}

var (
	reURL    = regexp.MustCompile(`(?i)\bhttps?://[^\s"'<>\\|]+`)
	reEmail  = regexp.MustCompile(`(?i)\b[a-z0-9._%+\-]{1,64}@[a-z0-9.\-]+\.[a-z]{2,24}\b`)
	reIPv4   = regexp.MustCompile(`\b(?:\d{1,3}\.){3}\d{1,3}\b`)
	reIPv6   = regexp.MustCompile(`(?i)\b(?:[0-9a-f]{1,4}:){2,7}[0-9a-f]{1,4}\b`)
	reDomain = regexp.MustCompile(`(?i)\b(?:[a-z0-9](?:[a-z0-9\-]{0,61}[a-z0-9])?\.)+[a-z]{2,24}\b`)
	reHash   = regexp.MustCompile(`(?i)\b(?:[a-f0-9]{64}|[a-f0-9]{40}|[a-f0-9]{32})\b`)
	reCVE    = regexp.MustCompile(`(?i)\bCVE-\d{4}-\d{4,7}\b`)
)

// File-like suffixes that look like TLDs but are not.
var fakeTLD = map[string]bool{"exe": true, "dll": true, "txt": true, "log": true, "json": true, "js": true, "py": true, "sh": true, "xml": true, "png": true, "jpg": true, "jpeg": true, "gif": true, "conf": true, "cfg": true, "tmp": true, "dat": true, "bin": true, "sys": true, "ini": true, "yaml": true, "yml": true, "html": true, "htm": true, "css": true, "php": true, "pdf": true, "doc": true, "docx": true, "xls": true, "xlsx": true, "zip": true, "gz": true, "tar": true, "bat": true, "ps1": true, "vbs": true, "lnk": true, "docm": true, "xlsm": true, "pptx": true, "dotm": true, "hta": true, "scr": true, "iso": true, "dmp": true, "vbe": true, "jse": true, "wsf": true, "psm1": true, "dat2": true, "evtx": true, "msi": true, "so": true, "jar": true, "java": true, "class": true, "go": true, "rb": true, "csv": true, "md": true, "svg": true, "ico": true, "woff": true, "map": true, "local": true, "internal": true, "lan": true, "localdomain": true, "arpa": true, "invalid": true, "test": true, "example": true}

// ExtractIOCs finds de-duplicated indicators in free text. Private/loopback/
// reserved IPs are returned too; use PublicIP to filter before external matching.
func ExtractIOCs(text string) []IOC {
	if len(text) > 64*1024 {
		text = text[:64*1024]
	}
	seen := map[string]bool{}
	var out []IOC
	add := func(t, v string) {
		k := t + "|" + v
		if !seen[k] {
			seen[k] = true
			out = append(out, IOC{t, v})
		}
	}
	rest := text
	for _, u := range reURL.FindAllString(text, -1) {
		u = strings.TrimRight(u, ".,;:)]}")
		add(TypeURL, u)
	}
	rest = reURL.ReplaceAllString(rest, " ")
	for _, m := range reEmail.FindAllString(rest, -1) {
		add(TypeEmail, strings.ToLower(m))
	}
	rest = reEmail.ReplaceAllString(rest, " ")
	for _, m := range reCVE.FindAllString(rest, -1) {
		add(TypeCVE, strings.ToUpper(m))
	}
	for _, m := range reHash.FindAllString(rest, -1) {
		add(TypeHash, strings.ToLower(m))
	}
	for _, m := range reIPv4.FindAllString(rest, -1) {
		if a, err := netip.ParseAddr(m); err == nil {
			add(TypeIP, a.String())
		}
	}
	for _, m := range reIPv6.FindAllString(rest, -1) {
		if a, err := netip.ParseAddr(m); err == nil {
			add(TypeIP, a.String())
		}
	}
	for _, m := range reDomain.FindAllString(rest, -1) {
		d := strings.ToLower(m)
		if _, err := netip.ParseAddr(d); err == nil {
			continue
		}
		tld := d[strings.LastIndex(d, ".")+1:]
		if fakeTLD[tld] {
			continue
		}
		add(TypeDomain, d)
	}
	return out
}

// PublicIP reports whether ip is globally routable (not private, loopback, link-local, etc.).
func PublicIP(ip string) bool {
	a, err := netip.ParseAddr(ip)
	if err != nil {
		return false
	}
	return a.IsGlobalUnicast() && !a.IsPrivate() && !a.IsLoopback() && !a.IsLinkLocalUnicast() && !a.IsMulticast() && !a.IsUnspecified()
}

// Normalize canonicalises an indicator for index lookups.
func Normalize(t, v string) string {
	v = strings.TrimSpace(v)
	switch t {
	case TypeIP:
		if a, err := netip.ParseAddr(v); err == nil {
			return a.String()
		}
		return v
	case TypeDomain, TypeEmail, TypeHash:
		return strings.ToLower(v)
	case TypeCVE:
		return strings.ToUpper(v)
	case TypeURL:
		return strings.TrimRight(v, "/")
	}
	return v
}

// TypeOf guesses the type of a single indicator string.
func TypeOf(v string) string {
	v = strings.TrimSpace(v)
	switch {
	case reURL.MatchString(v):
		return TypeURL
	case reEmail.MatchString(v) && reEmail.FindString(v) == v:
		return TypeEmail
	case reCVE.MatchString(v) && strings.EqualFold(reCVE.FindString(v), v):
		return TypeCVE
	case reHash.FindString(v) == v && v != "":
		return TypeHash
	}
	if _, err := netip.ParseAddr(v); err == nil {
		return TypeIP
	}
	if reDomain.FindString(v) == v && v != "" {
		return TypeDomain
	}
	return ""
}
