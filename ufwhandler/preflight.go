package ufwhandler

import (
	"bufio"
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"strings"
	"syscall"
	"time"
)

// CheckInstallation checks the persisted and loaded prerequisites for the
// documented UFW/Docker iptables integration. It never changes the firewall.
// A successful check is not an audit of custom subnet coverage or every packet
// path, and Docker's native nftables backend is not supported by this check.
func CheckInstallation(ctx context.Context, out io.Writer) error {
	return installationChecker{
		readFile: readInstallationFile,
		run:      runInstallationCommand,
		timeout:  10 * time.Second,
	}.check(ctx, out)
}

type installationChecker struct {
	readFile func(string) ([]byte, error)
	run      func(context.Context, string, ...string) ([]byte, error)
	timeout  time.Duration
}

func readInstallationFile(path string) ([]byte, error) {
	info, err := os.Stat(path)
	if err != nil {
		return nil, err
	}
	if !info.Mode().IsRegular() {
		return nil, fmt.Errorf("not a regular file")
	}
	// Nonblocking open also covers a path swapped to a FIFO after Stat.
	f, err := os.OpenFile(path, os.O_RDONLY|syscall.O_NONBLOCK, 0)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	info, err = f.Stat()
	if err != nil {
		return nil, err
	}
	if !info.Mode().IsRegular() {
		return nil, fmt.Errorf("not a regular file")
	}
	const maxConfigSize = 8 << 20
	data, err := io.ReadAll(io.LimitReader(f, maxConfigSize+1))
	if len(data) > maxConfigSize {
		return nil, fmt.Errorf("file exceeds %d bytes", maxConfigSize)
	}
	return data, err
}

func runInstallationCommand(ctx context.Context, name string, args ...string) ([]byte, error) {
	cmd := exec.CommandContext(ctx, name, args...)
	cmd.WaitDelay = time.Second
	cmd.Env = append(os.Environ(), "LC_ALL=C", "LANG=C")
	output, err := cmd.CombinedOutput()
	if ctx.Err() != nil {
		return nil, ctx.Err()
	}
	if err != nil {
		return nil, fmt.Errorf("%w: %s", err, strings.TrimSpace(string(output)))
	}
	return output, nil
}

func (c installationChecker) command(ctx context.Context, name string, args ...string) ([]byte, error) {
	limit := c.timeout
	if limit <= 0 || limit > 10*time.Second {
		limit = 10 * time.Second
	}
	ctx, cancel := context.WithTimeout(ctx, limit)
	defer cancel()
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	return c.run(ctx, name, args...)
}

func (c installationChecker) check(ctx context.Context, out io.Writer) error {
	if out == nil {
		out = io.Discard
	}
	var failures []error
	report := func(label string, err error, success string) {
		if err != nil {
			failures = append(failures, fmt.Errorf("%s: %w", label, err))
			_, writeErr := fmt.Fprintf(out, "FAIL %s: %v\n", label, err)
			if writeErr != nil {
				failures = append(failures, writeErr)
			}
			return
		}
		if _, err := fmt.Fprintf(out, "OK %s: %s\n", label, success); err != nil {
			failures = append(failures, err)
		}
	}
	warn := func(message string) {
		if _, err := fmt.Fprintf(out, "WARN %s\n", message); err != nil {
			failures = append(failures, err)
		}
	}

	config, configErr := c.readFile("/etc/default/ufw")
	var ipv6 bool
	if configErr == nil {
		ipv6, configErr = installationIPv6(string(config))
	}
	report("/etc/default/ufw", configErr, fmt.Sprintf("IPv6 enabled: %t", ipv6))

	status, statusErr := c.command(ctx, "ufw", "status")
	if statusErr == nil {
		if !installationUFWActive(string(status)) {
			statusErr = errors.New("UFW is inactive or its status cannot be verified; configure UFW, then enable it explicitly")
		}
	}
	report("UFW status", statusErr, "active")

	checkFamily := func(path, tool, userChain string) {
		data, err := c.readFile(path)
		if err == nil {
			var table installationTable
			table, err = parseInstallationRules(string(data))
			if err == nil {
				err = table.checkDockerUser(userChain)
			}
		}
		report(path, err, "committed filter rules contain the UFW hook and a following deny path")

		// One table snapshot keeps the chain and deny-path checks consistent.
		live, err := c.command(ctx, tool, "-w", "5", "-t", "filter", "-S")
		if err == nil {
			var table installationTable
			table, err = parseInstallationSnapshot(string(live))
			if err == nil {
				err = table.checkActive(userChain)
			}
		}
		if err != nil {
			err = fmt.Errorf("%w; verify Docker is running with its iptables integration and load the documented UFW/Docker rules", err)
		}
		report(tool+" active filter table", err, "FORWARD reaches DOCKER-USER; the UFW hook and a following deny path are loaded")
	}
	checkFamily("/etc/ufw/after.rules", "iptables", "ufw-user-forward")
	if configErr != nil {
		warn("IPv6 checks skipped because /etc/default/ufw could not be verified; installation prerequisites are incomplete.")
	} else if ipv6 {
		checkFamily("/etc/ufw/after6.rules", "ip6tables", "ufw6-user-forward")
	} else {
		warn("IPv6 checks skipped because IPV6=no in /etc/default/ufw; IPv6 Docker traffic is not validated.")
	}
	warn("These checks cover the documented iptables prerequisites only; custom subnet/port coverage, earlier conditional bypasses, full packet reachability, and Docker's native nftables backend are not audited.")
	if len(failures) != 0 {
		warn("Review the README Installation section or /usr/share/doc/ufw-docker-automated/README.Debian, configure and load UFW/Docker rules, then rerun check. No firewall configuration was changed.")
		return fmt.Errorf("installation prerequisites failed: %w", errors.Join(failures...))
	}
	_, err := fmt.Fprintln(out, "Required UFW/Docker hooks and deny paths found; custom subnet coverage not audited.")
	return err
}

func installationUFWActive(output string) bool {
	for _, line := range strings.Split(output, "\n") {
		line = strings.TrimSpace(line)
		if line != "" {
			return line == "Status: active"
		}
	}
	return false
}

func installationIPv6(config string) (bool, error) {
	var value string
	found := false
	for _, raw := range strings.Split(config, "\n") {
		line := strings.TrimSpace(installationStripComment(raw))
		line = strings.TrimSpace(strings.TrimPrefix(line, "export "))
		key, rhs, ok := strings.Cut(line, "=")
		if !ok || strings.TrimSpace(key) != "IPV6" {
			continue
		}
		words, err := splitUFWLine(strings.TrimSpace(rhs))
		if err != nil || len(words) != 1 {
			return false, errors.New("IPV6 must be a literal yes or no assignment")
		}
		value, found = words[0], true
	}
	if !found {
		return false, errors.New("missing IPV6=yes or IPV6=no assignment")
	}
	switch value {
	case "yes", "YES":
		return true, nil
	case "no", "NO":
		return false, nil
	default:
		return false, fmt.Errorf("unsupported IPV6 value %q; use yes or no", value)
	}
}

// Strip only shell-style comments outside quotes; never evaluate configuration.
func installationStripComment(line string) string {
	var quote byte
	escaped := false
	for i := 0; i < len(line); i++ {
		ch := line[i]
		if escaped {
			escaped = false
			continue
		}
		if ch == '\\' && quote != '\'' {
			escaped = true
			continue
		}
		if quote != 0 {
			if ch == quote {
				quote = 0
			}
			continue
		}
		if ch == '\'' || ch == '"' {
			quote = ch
		} else if ch == '#' && (i == 0 || line[i-1] == ' ' || line[i-1] == '\t') {
			return line[:i]
		}
	}
	return line
}

type installationRule struct {
	target        string
	unconditional bool
	goTo          bool
}

type installationTable map[string][]installationRule

// UFW loads sections through iptables-restore --noflush: declared user chains
// are flushed and rebuilt while other chains remain. Fold every committed
// filter section so a later change to a deny target cannot leave a false pass.
func parseInstallationRules(data string) (installationTable, error) {
	var current installationTable
	selected := make(installationTable)
	tableName := ""
	scanner := bufio.NewScanner(strings.NewReader(data))
	scanner.Buffer(make([]byte, 4096), 1<<20)
	for scanner.Scan() {
		line := strings.TrimSpace(installationStripComment(scanner.Text()))
		if line == "" {
			continue
		}
		if strings.HasPrefix(line, "*") {
			if tableName != "" {
				return nil, errors.New("table section is missing COMMIT")
			}
			tableName = strings.TrimPrefix(line, "*")
			current = make(installationTable)
			continue
		}
		if line == "COMMIT" {
			if tableName == "" {
				return nil, errors.New("COMMIT outside a table section")
			}
			if tableName == "filter" {
				for chain, rules := range current {
					selected[chain] = rules
				}
			}
			tableName = ""
			continue
		}
		if tableName == "filter" {
			if err := current.addLine(line, true); err != nil {
				return nil, err
			}
		} else if tableName == "" {
			return nil, fmt.Errorf("rule outside a table section: %s", line)
		}
	}
	if err := scanner.Err(); err != nil {
		return nil, err
	}
	if tableName != "" {
		return nil, errors.New("table section is missing COMMIT")
	}
	if _, exists := selected["DOCKER-USER"]; !exists {
		return nil, errors.New("no committed *filter section declares DOCKER-USER; install the README UFW/Docker configuration")
	}
	return selected, nil
}

func parseInstallationSnapshot(data string) (installationTable, error) {
	table := make(installationTable)
	for _, raw := range strings.Split(data, "\n") {
		line := strings.TrimSpace(raw)
		if line == "" {
			continue
		}
		if err := table.addLine(line, false); err != nil {
			return nil, err
		}
	}
	return table, nil
}

func (table installationTable) addLine(line string, stored bool) error {
	words, err := splitUFWLine(line)
	if err != nil || len(words) < 2 {
		return fmt.Errorf("cannot parse filter rule %q", line)
	}
	if stored && strings.HasPrefix(words[0], ":") {
		if len(words) != 3 || strings.TrimPrefix(words[0], ":") == "" {
			return fmt.Errorf("invalid chain declaration %q", line)
		}
		chain := strings.TrimPrefix(words[0], ":")
		if _, exists := table[chain]; exists {
			return fmt.Errorf("duplicate chain declaration %s", chain)
		}
		table[chain] = nil
		return nil
	}
	if !stored && ((words[0] == "-N" && len(words) == 2) || (words[0] == "-P" && len(words) == 3)) {
		if _, exists := table[words[1]]; exists {
			return fmt.Errorf("duplicate chain declaration %s", words[1])
		}
		table[words[1]] = nil
		return nil
	}
	if words[0] != "-A" && words[0] != "--append" {
		return fmt.Errorf("unsupported filter directive %q", words[0])
	}
	if _, exists := table[words[1]]; !exists {
		return fmt.Errorf("filter chain %s is not declared", words[1])
	}
	rule := installationRule{unconditional: true}
	for i := 2; i < len(words); i++ {
		switch words[i] {
		case "-j", "--jump", "-g", "--goto":
			if i+1 >= len(words) || rule.target != "" {
				return fmt.Errorf("invalid jump in %q", line)
			}
			rule.goTo = words[i] == "-g" || words[i] == "--goto"
			i++
			rule.target = words[i]
		case "-m", "--match":
			if i+1 < len(words) && words[i+1] == "comment" {
				i++
			} else {
				rule.unconditional = false
			}
		case "--comment":
			if i+1 >= len(words) {
				return fmt.Errorf("missing comment in %q", line)
			}
			i++
		default:
			rule.unconditional = false
		}
	}
	table[words[1]] = append(table[words[1]], rule)
	return nil
}

func (table installationTable) hookIndex(chain, target string) (int, error) {
	rules, exists := table[chain]
	if !exists {
		return -1, fmt.Errorf("missing %s chain", chain)
	}
	if _, exists := table[target]; !exists {
		return -1, fmt.Errorf("missing %s chain", target)
	}
	for i, rule := range rules {
		if rule.unconditional && rule.target == target && !rule.goTo {
			return i, nil
		}
		if rule.unconditional && (installationTerminal(rule) ||
			table.unconditionalDeny(rule.target, make(map[string]bool)) ||
			(chain == "FORWARD" && (rule.target == "DOCKER-FORWARD" || rule.target == "DOCKER" || rule.target == "DOCKER-BRIDGE" || rule.target == "DOCKER-INGRESS"))) {
			return -1, fmt.Errorf("%s reaches %s before the required unconditional jump to %s", chain, rule.target, target)
		}
	}
	return -1, fmt.Errorf("%s has no unconditional jump to %s", chain, target)
}

func installationTerminal(rule installationRule) bool {
	return rule.goTo || rule.target == "RETURN" || rule.target == "ACCEPT" || rule.target == "DROP" || rule.target == "REJECT"
}

func (table installationTable) checkDockerUser(userChain string) error {
	index, err := table.hookIndex("DOCKER-USER", userChain)
	if err != nil {
		return err
	}
	for _, rule := range table["DOCKER-USER"][index+1:] {
		if rule.target == "DROP" || rule.target == "REJECT" ||
			(rule.target != userChain && table.unconditionalDeny(rule.target, make(map[string]bool))) {
			return nil
		}
		if rule.unconditional && installationTerminal(rule) {
			break
		}
	}
	return fmt.Errorf("DOCKER-USER has no verifiable deny path after %s and before an unconditional return/accept; a forwarding hook alone does not block unmatched Docker traffic", userChain)
}

// Recognize logging-then-DROP chains without assuming the README chain names or
// subnet constants. A chain containing an earlier possible accept/return is not
// treated as an unconditional deny target.
func (table installationTable) unconditionalDeny(chain string, visiting map[string]bool) bool {
	if visiting[chain] {
		return false
	}
	visiting[chain] = true
	defer delete(visiting, chain)
	for _, rule := range table[chain] {
		if rule.target == "ACCEPT" || rule.target == "RETURN" || rule.goTo {
			return false
		}
		if !rule.unconditional {
			continue
		}
		if rule.target == "DROP" || rule.target == "REJECT" {
			return true
		}
		if rule.target != "" && rule.target != "LOG" && rule.target != "NFLOG" {
			return table.unconditionalDeny(rule.target, visiting)
		}
	}
	return false
}

func (table installationTable) checkActive(userChain string) error {
	if _, err := table.hookIndex("FORWARD", "DOCKER-USER"); err != nil {
		return err
	}
	return table.checkDockerUser(userChain)
}
