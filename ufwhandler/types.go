package ufwhandler

import (
	"fmt"
	"net/netip"
	"regexp"
	"strconv"
	"strings"
	"unicode"
)

// Rule describes a routed UFW rule. Arguments are passed directly to UFW,
// never interpreted by a shell.
type Rule struct {
	Action  string
	From    string
	To      string
	Port    string
	Proto   string
	Comment string
}

var (
	containerNamePattern  = regexp.MustCompile(`^[a-zA-Z0-9][a-zA-Z0-9_.-]*$`)
	containerIDPattern    = regexp.MustCompile(`^[a-f0-9]{12,64}$`)
	managedCommentPattern = regexp.MustCompile(`^ufw-docker-automated:([a-f0-9]{12}) ([a-zA-Z0-9][a-zA-Z0-9_.-]*)(?: (.+))?$`)
	legacyCommentPattern  = regexp.MustCompile(`^([a-zA-Z0-9][a-zA-Z0-9_.-]*):([a-f0-9]{12})(?: (.+))?$`)
)

// ManagedComment recognizes this application's namespace and the exact
// name:short-ID format used by earlier releases.
func ManagedComment(comment string) bool {
	if validateComment(comment) != nil {
		return false
	}
	if strings.HasPrefix(comment, "ufw-docker-automated:") {
		return managedCommentPattern.MatchString(comment)
	}
	return legacyCommentPattern.MatchString(comment)
}

func canonicalComment(comment string) string {
	if strings.HasPrefix(comment, "ufw-docker-automated:") {
		return comment
	}
	if match := legacyCommentPattern.FindStringSubmatch(comment); match != nil {
		value := "ufw-docker-automated:" + match[2] + " " + match[1]
		if match[3] != "" {
			value += " " + match[3]
		}
		return value
	}
	return comment
}

func validateComment(comment string) error {
	for _, ch := range comment {
		if unicode.IsControl(ch) || ch == '\'' {
			return fmt.Errorf("UFW comment contains an unsupported control character or apostrophe")
		}
	}
	return nil
}

// Args returns a complete rule argument list, beginning with route and action.
func (r Rule) Args() []string {
	args := []string{"route", r.Action}
	if r.Proto != "" {
		args = append(args, "proto", r.Proto)
	}
	args = append(args, "from", r.From, "to", r.To)
	if r.Port != "" {
		args = append(args, "port", r.Port)
	}
	if r.Comment != "" {
		args = append(args, "comment", r.Comment)
	}
	return args
}

// Key includes comment information, treating legacy ownership comments as
// equivalent to the corresponding current-format comment.
func (r Rule) Key() string {
	if normalized, err := NormalizeRule(r); err == nil {
		r = normalized
	}
	return strings.Join([]string{r.Action, r.From, r.To, r.Port, r.Proto, canonicalComment(r.Comment)}, "\x00")
}

// MatchKey identifies UFW match behavior independently of the comment.
func (r Rule) MatchKey() string {
	r.Comment = ""
	return r.Key()
}

// NormalizeRule validates and canonicalizes supported route rules so Docker
// desired state and UFW output can be compared semantically.
func NormalizeRule(r Rule) (Rule, error) {
	r.Action = strings.ToLower(strings.TrimSpace(r.Action))
	if r.Action != "allow" && r.Action != "deny" {
		return Rule{}, fmt.Errorf("unsupported rule action %q", r.Action)
	}
	var err error
	var fromFamily, toFamily int
	r.From, fromFamily, err = normalizeAddress(r.From, true)
	if err != nil {
		return Rule{}, fmt.Errorf("invalid source: %w", err)
	}
	r.To, toFamily, err = normalizeAddress(r.To, true)
	if err != nil {
		return Rule{}, fmt.Errorf("invalid destination: %w", err)
	}
	if fromFamily != 0 && toFamily != 0 && fromFamily != toFamily {
		return Rule{}, fmt.Errorf("source and destination address families differ")
	}
	// An opposite endpoint fixes the address family of a wildcard prefix.
	if (r.From == "0.0.0.0/0" || r.From == "::/0") && toFamily != 0 {
		r.From = "any"
	}
	if (r.To == "0.0.0.0/0" || r.To == "::/0") && fromFamily != 0 {
		r.To = "any"
	}
	r.Proto = strings.ToLower(strings.TrimSpace(r.Proto))
	if r.Proto == "any" {
		r.Proto = ""
	}
	if r.Proto != "" && r.Proto != "tcp" && r.Proto != "udp" {
		return Rule{}, fmt.Errorf("unsupported rule protocol %q", r.Proto)
	}
	r.Port = strings.TrimSpace(r.Port)
	if r.Port == "any" {
		r.Port = ""
	}
	if r.Port != "" {
		r.Port, err = normalizePort(r.Port)
		if err != nil {
			return Rule{}, err
		}
	}
	if err := validateComment(r.Comment); err != nil {
		return Rule{}, err
	}
	return r, nil
}

func normalizePort(port string) (string, error) {
	if port == "" {
		return "", fmt.Errorf("empty port")
	}
	for _, ch := range port {
		if ch < '0' || ch > '9' {
			return "", fmt.Errorf("invalid port %q: expected a number between 1 and 65535", port)
		}
	}
	number, err := strconv.Atoi(port)
	if err != nil || number < 1 || number > 65535 {
		return "", fmt.Errorf("invalid port %q: expected a number between 1 and 65535", port)
	}
	return strconv.Itoa(number), nil
}

func normalizeAddress(value string, allowAny bool) (string, int, error) {
	value = strings.TrimSpace(value)
	if allowAny && (value == "" || strings.EqualFold(value, "any")) {
		return "any", 0, nil
	}
	if ip, err := netip.ParseAddr(value); err == nil && ip.Zone() == "" {
		ip = ip.Unmap()
		return ip.String(), ip.BitLen(), nil
	}
	if prefix, err := netip.ParsePrefix(value); err == nil {
		if prefix.Addr().Is4In6() && prefix.Bits() >= 96 {
			prefix = netip.PrefixFrom(prefix.Addr().Unmap(), prefix.Bits()-96)
		}
		prefix = prefix.Masked()
		if prefix.Bits() == prefix.Addr().BitLen() {
			return prefix.Addr().String(), prefix.Addr().BitLen(), nil
		}
		return prefix.String(), prefix.Addr().BitLen(), nil
	}
	return "", 0, fmt.Errorf("%q is not an IP address or CIDR", value)
}
