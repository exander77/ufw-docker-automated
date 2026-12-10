package ufwhandler

import (
	"bufio"
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"net/netip"
	"os"
	"os/exec"
	"sort"
	"strconv"
	"strings"
	"time"
	"unicode"
)

// Firewall reconciles rules from UFW itself, rather than relying on an event
// cache. The caller must serialize reconciliation across processes.
type Firewall struct {
	// Run executes ufw with separate arguments. Tests can replace this function;
	// it must honor ctx and return an error on unsuccessful execution.
	Run            func(ctx context.Context, args ...string) ([]byte, error)
	CommandTimeout time.Duration
}

func NewFirewall() *Firewall {
	return &Firewall{Run: runUFW, CommandTimeout: 30 * time.Second}
}

func runUFW(ctx context.Context, args ...string) ([]byte, error) {
	name := "ufw"
	if os.Geteuid() != 0 {
		name = "sudo"
		args = append([]string{"-n", "ufw"}, args...)
	}
	cmd := exec.CommandContext(ctx, name, args...)
	// Parsing is deliberately strict; localized diagnostics must not look like
	// an empty ruleset. LC_ALL overrides other inherited locale variables.
	cmd.Env = append(os.Environ(), "LC_ALL=C", "LANG=C")
	var stderr bytes.Buffer
	cmd.Stderr = &stderr
	stdout, err := cmd.Output()
	if err != nil {
		return nil, fmt.Errorf("%w: %s", err, strings.TrimSpace(stderr.String()))
	}
	return stdout, nil
}

func (f *Firewall) command(ctx context.Context, args ...string) ([]byte, error) {
	timeout := f.CommandTimeout
	if timeout <= 0 {
		timeout = 30 * time.Second
	}
	ctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	run := f.Run
	if run == nil {
		run = runUFW
	}
	return run(ctx, args...)
}

type observedRule struct {
	rule    Rule
	managed bool
	route   bool
	// Comparable rules have the same packet selectors as rules we generate.
	// Interfaces, application profiles and source ports make a rule distinct.
	comparable bool
}

type firewallChange struct {
	kind string
	args []string
	// UFW does not provide an atomic move. Reordering a deny is performed only
	// after all additions succeed; either move command failing attempts to
	// restore that deny immediately, even if the caller canceled the pass.
	restore *Rule
}

// Reconcile validates the complete snapshot and desired rules before making
// changes. A dry run executes exactly the same planner but only reads UFW.
// Every later attempt starts from a fresh snapshot, including after failures.
func (f *Firewall) Reconcile(ctx context.Context, desired []Rule, dryRun bool, out io.Writer) error {
	if out == nil {
		out = io.Discard
	}
	actual, err := f.read(ctx)
	if err != nil {
		return err
	}
	changes, err := planFirewall(actual, desired)
	if err != nil {
		return err
	}
	for _, change := range changes {
		prefix := ""
		if dryRun {
			prefix = "DRY-RUN "
		}
		if _, err := fmt.Fprintf(out, "%s%s ufw %s\n", prefix, change.kind, displayArgs(change.args)); err != nil {
			failure := fmt.Errorf("write reconciliation output: %w", err)
			if !dryRun {
				failure = f.restoreDeny(ctx, change.restore, failure)
			}
			return failure
		}
		if dryRun {
			continue
		}
		if _, err := f.command(ctx, change.args...); err != nil {
			failure := fmt.Errorf("ufw %s: %w", displayArgs(change.args), err)
			return f.restoreDeny(ctx, change.restore, failure)
		}
	}
	if dryRun {
		_, err := fmt.Fprintf(out, "Dry run: %d command(s); no rules changed.\n", len(changes))
		return err
	}
	if len(changes) == 0 {
		_, err := fmt.Fprintln(out, "UFW rules already match running containers.")
		return err
	}
	// UFW can exit successfully when it skips an existing rule. Verify its
	// actual result instead of treating exit status alone as convergence.
	after, err := f.read(ctx)
	if err != nil {
		return fmt.Errorf("verify updated firewall: %w", err)
	}
	remaining, err := planFirewall(after, desired)
	if err != nil {
		return fmt.Errorf("verify updated firewall: %w", err)
	}
	if len(remaining) > 0 {
		return fmt.Errorf("UFW has not converged (%d command(s) remain); next reconciliation will retry from actual rules", len(remaining))
	}
	_, err = fmt.Fprintf(out, "Reconciled UFW rules (%d command(s)).\n", len(changes))
	return err
}

func (f *Firewall) restoreDeny(ctx context.Context, rule *Rule, failure error) error {
	if rule == nil {
		return failure
	}
	restoreCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 5*time.Second)
	defer cancel()
	if _, err := f.command(restoreCtx, rule.Args()...); err != nil {
		return errors.Join(failure, fmt.Errorf("restoring moved deny also failed: %w", err))
	}
	return failure
}

func (f *Firewall) read(ctx context.Context) ([]observedRule, error) {
	data, err := f.command(ctx, "show", "added")
	if err != nil {
		return nil, fmt.Errorf("read UFW rules: %w", err)
	}
	rules, err := parseAdded(string(data))
	if err != nil {
		return nil, fmt.Errorf("parse UFW rules: %w", err)
	}
	return rules, nil
}

func selectorKey(rule Rule) string {
	rule.Action = "allow"
	rule.Comment = ""
	return rule.MatchKey()
}

func planFirewall(actual []observedRule, wanted []Rule) ([]firewallChange, error) {
	var desired []Rule
	bySelector := make(map[string]Rule)
	for _, candidate := range wanted {
		rule, err := NormalizeRule(candidate)
		if err != nil {
			return nil, fmt.Errorf("invalid desired rule: %w", err)
		}
		if !ManagedComment(rule.Comment) {
			return nil, fmt.Errorf("desired rule has no managed ownership comment: %q", rule.Comment)
		}
		key := selectorKey(rule)
		if previous, exists := bySelector[key]; exists {
			if previous.Key() != rule.Key() {
				return nil, fmt.Errorf("desired rules conflict on the same UFW packet selectors: %q and %q", previous.Comment, rule.Comment)
			}
			continue
		}
		bySelector[key] = rule
		desired = append(desired, rule)
	}
	for _, existing := range actual {
		if existing.comparable && !existing.managed {
			if rule, exists := bySelector[selectorKey(existing.rule)]; exists {
				return nil, fmt.Errorf("desired rule %q conflicts with an unmanaged UFW rule (%q); refusing to replace it", rule.Comment, existing.rule.Comment)
			}
		}
	}
	current := append([]observedRule(nil), actual...)
	var changes []firewallChange
	// Allow additions must all succeed before any existing deny is moved.
	for _, action := range []string{"allow", "deny"} {
		for _, rule := range desired {
			if rule.Action != action {
				continue
			}
			key := selectorKey(rule)
			position := -1
			for i, existing := range current {
				if existing.managed && selectorKey(existing.rule) == key {
					if position >= 0 {
						// Different comments on duplicate selectors are visible in
						// show added. Delete the old copies before updating the kept
						// rule so a later deletion cannot remove the new comment.
						changes = append(changes, deleteChange(existing.rule))
						current[i] = observedRule{}
						continue
					}
					position = i
				}
			}
			if position >= 0 && current[position].rule.Key() == rule.Key() {
				continue
			}
			changes = append(changes, firewallChange{kind: "ADD", args: rule.Args()})
			entry := observedRule{rule: rule, managed: true, route: true, comparable: true}
			if position >= 0 {
				// UFW updates an existing selector in place when its action or
				// comment changes. It does not append a second distinct rule.
				current[position] = entry
			} else {
				current = append(current, entry)
			}
		}
	}
	for i, existing := range current {
		if !existing.managed {
			continue
		}
		if _, exists := bySelector[selectorKey(existing.rule)]; !exists {
			changes = append(changes, deleteChange(existing.rule))
			current[i] = observedRule{}
		}
	}
	// show added is not a numbered rule list: it combines IPv4/IPv6 and
	// de-duplicates application rules. Inserting at a line number is unsafe.
	// Instead move only managed denies that shadow an intended allow. Manual
	// rules and their relative ordering remain untouched.
	for i, existing := range current {
		if !existing.managed || existing.rule.Action != "deny" {
			continue
		}
		for _, later := range current[i+1:] {
			if later.managed && later.rule.Action == "allow" && rulesOverlap(existing.rule, later.rule) {
				// Moving this deny past a manual allow could expose traffic
				// previously blocked by the deny. Even foreign profiles or
				// interface/source-port rules can overlap; their parsed address
				// constraints narrow this check without guessing what a profile
				// expands to. Reject the complete plan before any mutation.
				for _, crossed := range current[i+1:] {
					if crossed.route && !crossed.managed && (crossed.rule.Action == "allow" || crossed.rule.Action == "limit") && rulesOverlap(existing.rule, crossed.rule) {
						return nil, fmt.Errorf("cannot move managed deny %q past overlapping unmanaged route %s rule (%q); adjust manual rule ordering before reconciling", existing.rule.Comment, crossed.rule.Action, crossed.rule.Comment)
					}
				}
				rule := existing.rule
				remove := deleteChange(rule)
				remove.restore = &rule
				changes = append(changes, remove, firewallChange{kind: "ADD", args: rule.Args(), restore: &rule})
				break
			}
		}
	}
	return changes, nil
}

func deleteChange(rule Rule) firewallChange {
	args := rule.Args()
	args = append([]string{"route", "delete"}, args[1:]...)
	return firewallChange{kind: "DELETE", args: args}
}

func rulesOverlap(a, b Rule) bool {
	family := func(rule Rule) int {
		for _, address := range []string{rule.From, rule.To} {
			if ip, err := netip.ParseAddr(address); err == nil {
				return ip.BitLen()
			}
			if prefix, err := netip.ParsePrefix(address); err == nil {
				return prefix.Addr().BitLen()
			}
		}
		return 0
	}
	if af, bf := family(a), family(b); af != 0 && bf != 0 && af != bf {
		return false
	}
	if a.Proto != "" && b.Proto != "" && a.Proto != b.Proto {
		return false
	}
	return addressesOverlap(a.From, b.From) && addressesOverlap(a.To, b.To) && portsOverlap(a.Port, b.Port)
}

func addressesOverlap(a, b string) bool {
	if a == "any" || b == "any" || a == "" || b == "" {
		return true
	}
	toPrefix := func(s string) netip.Prefix {
		if prefix, err := netip.ParsePrefix(s); err == nil {
			return prefix
		}
		addr, err := netip.ParseAddr(s)
		if err != nil {
			return netip.Prefix{}
		}
		return netip.PrefixFrom(addr, addr.BitLen())
	}
	x, y := toPrefix(a), toPrefix(b)
	return x.IsValid() && y.IsValid() && x.Overlaps(y)
}

func portsOverlap(a, b string) bool {
	if a == "" || b == "" {
		return true
	}
	rangeOf := func(s string) (int, int) {
		parts := strings.Split(s, ":")
		first, _ := strconv.Atoi(parts[0])
		last := first
		if len(parts) == 2 {
			last, _ = strconv.Atoi(parts[1])
		}
		return first, last
	}
	for _, x := range strings.Split(a, ",") {
		for _, y := range strings.Split(b, ",") {
			x1, x2 := rangeOf(x)
			y1, y2 := rangeOf(y)
			if x1 <= y2 && y1 <= x2 {
				return true
			}
		}
	}
	return false
}

func parseAdded(output string) ([]observedRule, error) {
	const header = "Added user rules (see 'ufw status' for running firewall):"
	scanner := bufio.NewScanner(strings.NewReader(output))
	scanner.Buffer(make([]byte, 4096), 1024*1024)
	headerSeen, noneSeen := false, false
	var rules []observedRule
	line := 0
	for scanner.Scan() {
		line++
		text := strings.TrimSpace(scanner.Text())
		if text == "" {
			continue
		}
		if !headerSeen {
			if text != header {
				return nil, fmt.Errorf("line %d: missing expected show added header", line)
			}
			headerSeen = true
			continue
		}
		if text == "(None)" && len(rules) == 0 && !noneSeen {
			noneSeen = true
			continue
		}
		if noneSeen {
			return nil, fmt.Errorf("line %d: unexpected data after empty ruleset", line)
		}
		words, err := splitUFWLine(text)
		if err != nil {
			return nil, fmt.Errorf("line %d: %w", line, err)
		}
		rule, err := parseAddedRule(words)
		if err != nil {
			return nil, fmt.Errorf("line %d: %w", line, err)
		}
		rules = append(rules, rule)
	}
	if err := scanner.Err(); err != nil {
		return nil, err
	}
	if !headerSeen || (len(rules) == 0 && !noneSeen) {
		return nil, fmt.Errorf("incomplete show added output")
	}
	return rules, nil
}

func parseAddedRule(words []string) (observedRule, error) {
	if len(words) < 3 || words[0] != "ufw" {
		return observedRule{}, fmt.Errorf("unexpected UFW rule syntax")
	}
	words = words[1:]
	route := words[0] == "route"
	if route {
		words = words[1:]
	}
	if len(words) < 2 {
		return observedRule{}, fmt.Errorf("incomplete UFW rule")
	}
	rule := Rule{Action: words[0], From: "any", To: "any"}
	switch rule.Action {
	case "allow", "deny", "reject", "limit":
	default:
		return observedRule{}, fmt.Errorf("unrecognized UFW action %q", rule.Action)
	}
	words = words[1:]
	if len(words) >= 2 && words[len(words)-2] == "comment" {
		rule.Comment = words[len(words)-1]
		words = words[:len(words)-2]
	}
	managed := ManagedComment(rule.Comment)
	if !route {
		if managed {
			return observedRule{}, fmt.Errorf("managed ownership comment found on non-route rule")
		}
		return observedRule{rule: rule}, nil
	}
	if len(words) == 0 {
		return observedRule{}, fmt.Errorf("route rule has no selectors")
	}
	comparable := true
	unsupported := false
	seen := make(map[string]bool)
	for i := 0; i < len(words); {
		word := words[i]
		if seen[word] && (word == "from" || word == "to" || word == "proto") {
			return observedRule{}, fmt.Errorf("duplicate %s clause", word)
		}
		seen[word] = true
		switch word {
		case "from", "to", "proto":
			if i+1 >= len(words) {
				return observedRule{}, fmt.Errorf("incomplete %s clause", word)
			}
			value := words[i+1]
			switch word {
			case "from":
				rule.From = value
			case "to":
				rule.To = value
			case "proto":
				rule.Proto = value
			}
			i += 2
			if word != "proto" && i < len(words) && (words[i] == "port" || words[i] == "app") {
				if i+1 >= len(words) {
					return observedRule{}, fmt.Errorf("incomplete %s clause", words[i])
				}
				if word == "to" && words[i] == "port" {
					rule.Port = words[i+1]
				} else {
					comparable, unsupported = false, true
				}
				i += 2
			}
		case "in", "out":
			if i+2 >= len(words) || words[i+1] != "on" {
				return observedRule{}, fmt.Errorf("invalid route interface clause")
			}
			comparable, unsupported = false, true
			i += 3
		case "log", "log-all":
			// Logging does not prevent UFW's selector-based replacement.
			unsupported = true
			i++
		default:
			if i != len(words)-1 || seen["from"] || seen["to"] || seen["proto"] {
				return observedRule{}, fmt.Errorf("unrecognized route clause %q", word)
			}
			// UFW also emits the short form for any-to-any port rules.
			port, proto, _ := strings.Cut(word, "/")
			if _, err := strconv.Atoi(strings.Split(strings.Split(port, ":")[0], ",")[0]); err == nil {
				rule.Port, rule.Proto = port, proto
			} else {
				comparable, unsupported = false, true // application profile
			}
			i++
		}
	}
	if managed && (unsupported || (rule.Action != "allow" && rule.Action != "deny")) {
		return observedRule{}, fmt.Errorf("managed rule has unsupported selectors or action")
	}
	// Foreign reject/limit rules can still be overwritten by UFW's matcher.
	action, proto, port, comment := rule.Action, rule.Proto, rule.Port, rule.Comment
	rule.Action = "allow"
	// Reading existing rules must not impose restrictions intended for label
	// generation. UFW supports port lists/ranges, additional protocols and
	// comments with more UTF-8 bytes than our generated-comment byte limit.
	rule.Proto, rule.Port, rule.Comment = "", "", ""
	normalized, err := NormalizeRule(rule)
	if err != nil {
		return observedRule{}, fmt.Errorf("invalid UFW rule: %w", err)
	}
	normalized.Action, normalized.Comment = action, comment
	normalized.Proto = strings.ToLower(proto)
	if normalized.Proto == "any" {
		normalized.Proto = ""
	}
	normalized.Port, err = normalizeObservedPort(port)
	if err != nil {
		return observedRule{}, err
	}
	if managed && normalized.Proto != "" && normalized.Proto != "tcp" && normalized.Proto != "udp" {
		return observedRule{}, fmt.Errorf("managed rule has unsupported protocol")
	}
	return observedRule{rule: normalized, managed: managed, route: true, comparable: comparable}, nil
}

func normalizeObservedPort(port string) (string, error) {
	if port == "" || port == "any" {
		return "", nil
	}
	ports := strings.Split(port, ",")
	for i, part := range ports {
		ends := strings.Split(part, ":")
		if len(ends) > 2 {
			return "", fmt.Errorf("invalid UFW port %q", port)
		}
		previous := -1
		for j, endpoint := range ends {
			n, err := strconv.Atoi(endpoint)
			if err != nil || n < 1 || n > 65535 || n < previous {
				return "", fmt.Errorf("invalid UFW port %q", port)
			}
			ends[j], previous = strconv.Itoa(n), n
		}
		ports[i] = strings.Join(ends, ":")
	}
	sort.SliceStable(ports, func(i, j int) bool {
		a, _ := strconv.Atoi(strings.Split(ports[i], ":")[0])
		b, _ := strconv.Atoi(strings.Split(ports[j], ":")[0])
		return a < b
	})
	return strings.Join(ports, ","), nil
}

// splitUFWLine decodes shell-style quoting without evaluating a shell. Dollar
// signs, command substitutions, backticks and semicolons are always data.
func splitUFWLine(line string) ([]string, error) {
	var words []string
	var word strings.Builder
	quote := rune(0)
	escaped, started := false, false
	for _, r := range line {
		if r == 0 || r == '\r' || r == '\n' {
			return nil, fmt.Errorf("control character in UFW output")
		}
		if escaped {
			if quote == '"' && r != '"' && r != '\\' && r != '$' && r != '`' {
				word.WriteRune('\\')
			}
			word.WriteRune(r)
			escaped = false
			continue
		}
		if r == '\\' && quote != '\'' {
			escaped, started = true, true
			continue
		}
		if quote != 0 {
			if r == quote {
				quote = 0
			} else {
				word.WriteRune(r)
			}
			continue
		}
		if r == '\'' || r == '"' {
			quote, started = r, true
			continue
		}
		if unicode.IsSpace(r) {
			if started {
				words = append(words, word.String())
				word.Reset()
				started = false
			}
			continue
		}
		word.WriteRune(r)
		started = true
	}
	if quote != 0 || escaped {
		return nil, fmt.Errorf("unterminated quoting in UFW output")
	}
	if started {
		words = append(words, word.String())
	}
	return words, nil
}

func displayArgs(args []string) string {
	quoted := make([]string, len(args))
	for i, arg := range args {
		if arg != "" && !strings.ContainsAny(arg, " \t\n\r'\"\\$`;|&()<>") {
			quoted[i] = arg
		} else {
			quoted[i] = "'" + strings.ReplaceAll(arg, "'", "'\\''") + "'"
		}
	}
	return strings.Join(quoted, " ")
}
