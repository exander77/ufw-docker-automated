package ufwhandler

import (
	"bytes"
	"context"
	"errors"
	"reflect"
	"strings"
	"testing"
	"time"
)

const showAddedHeader = "Added user rules (see 'ufw status' for running firewall):\n"

func ownedRule(action, from, to, port, proto, comment string) Rule {
	return Rule{Action: action, From: from, To: to, Port: port, Proto: proto,
		Comment: "ufw-docker-automated:012345abcdef demo" + comment}
}

func observed(t *testing.T, lines ...string) []observedRule {
	t.Helper()
	if len(lines) == 0 {
		lines = []string{"(None)"}
	}
	rules, err := parseAdded(showAddedHeader + strings.Join(lines, "\n"))
	if err != nil {
		t.Fatal(err)
	}
	return rules
}

func TestParseCanonicalAddedRules(t *testing.T) {
	rules := observed(t,
		"ufw route allow to 172.17.0.2 port 443 proto tcp comment 'demo:012345abcdef Web'",
		"ufw route deny from 172.17.0.2 comment 'demo:012345abcdef'",
		"ufw route allow from 2001:db8:0::1234/128 to 2001:db8:1::9876/64 port 53 proto udp comment 'ufw-docker-automated:012345abcdef demo DNS'",
		"ufw allow 22/tcp comment 'administrator SSH'",
		"ufw route allow in on eth0 out on eth1 to any app 'WWW Full' comment 'manually managed'",
		"ufw route reject log from 172.17.0.2 to any comment 'manual deny'",
		"ufw route allow log 80/tcp comment 'manual HTTP'",
		"ufw route allow from 10.0.0.0/8 to any proto esp comment 'IPSec'",
		"ufw route allow from 10.0.0.0/8 to any port 80,443 proto tcp comment '"+strings.Repeat("ř", 100)+"'",
		"ufw route allow to 172.17.0.2 port 8000:8100 proto tcp comment 'manual range'",
	)
	if got := rules[0].rule.From; got != "any" {
		t.Fatalf("omitted source = %q", got)
	}
	if got := rules[1].rule.To; got != "any" {
		t.Fatalf("omitted destination = %q", got)
	}
	if got := rules[2].rule.From; got != "2001:db8::1234" {
		t.Fatalf("IPv6 host = %q", got)
	}
	if got := rules[2].rule.To; got != "2001:db8:1::/64" {
		t.Fatalf("IPv6 network = %q", got)
	}
	for _, i := range []int{0, 1, 2} {
		if !rules[i].managed || !rules[i].comparable {
			t.Fatalf("rule %d lost managed identity", i)
		}
	}
	if rules[3].comparable || rules[4].comparable || !rules[5].comparable || !rules[6].comparable {
		t.Fatal("foreign selectors incorrectly classified")
	}
	if got := rules[7].rule.Proto; got != "esp" {
		t.Fatalf("foreign protocol = %q", got)
	}
	if got := rules[8].rule.Port; got != "80,443" {
		t.Fatalf("foreign port list = %q", got)
	}
	if got := rules[9].rule.Port; got != "8000:8100" {
		t.Fatalf("foreign port range = %q", got)
	}
}

func TestParseAddedRejectsIncompleteSnapshot(t *testing.T) {
	for _, output := range []string{
		"", showAddedHeader, "ERROR: insufficient permissions",
		showAddedHeader + "(None)\nufw allow 22",
		showAddedHeader + "ufw route allow to 172.17.0.2 comment 'unterminated",
		showAddedHeader + "ufw route allow to 172.17.0.2 unexpected value comment 'demo:012345abcdef'",
		showAddedHeader + "ufw route allow in on eth0 to 172.17.0.2 comment 'demo:012345abcdef'",
		showAddedHeader + "ufw route allow to 172.17.0.2 to 172.17.0.3 comment 'demo:012345abcdef'",
		showAddedHeader + "ufw route allow to comment 'demo:012345abcdef'",
		showAddedHeader + "ufw route allow to 172.17.0.2 comment 'demo:012345abcdef'\nwarning: truncated output",
	} {
		t.Run(output, func(t *testing.T) {
			if _, err := parseAdded(output); err == nil {
				t.Fatal("accepted unsafe or incomplete output")
			}
		})
	}
}

func TestOwnershipIsNarrow(t *testing.T) {
	rules := observed(t,
		"ufw route allow to 172.17.0.2 comment 'manual:change-request-42'",
		"ufw route allow to 172.17.0.3 comment 'demo:012345abcdefXYZ'",
		"ufw route allow to 172.17.0.4 comment 'ufw-docker-automated:012345abcdef'",
		"ufw route allow to 172.17.0.5 comment 'demo:012345abcdef retired'",
	)
	changes, err := planFirewall(rules, nil)
	if err != nil {
		t.Fatal(err)
	}
	if len(changes) != 1 || !strings.Contains(displayArgs(changes[0].args), "172.17.0.5") {
		t.Fatalf("unexpected cleanup: %#v", changes)
	}
}

func TestForeignCollisionAbortsEvenForDifferentActionOrLogging(t *testing.T) {
	wanted := ownedRule("allow", "172.17.0.2", "any", "", "", "")
	for _, action := range []string{"allow", "deny", "reject log", "limit log-all"} {
		rules := observed(t, "ufw route "+action+" from 172.17.0.2 comment 'administrator'")
		if _, err := planFirewall(rules, []Rule{wanted}); err == nil || !strings.Contains(err.Error(), "unmanaged") {
			t.Fatalf("collision %q not rejected: %v", action, err)
		}
	}
}

func TestPlanMissingAllowBeforeExistingDeny(t *testing.T) {
	allow := ownedRule("allow", "172.17.0.2", "8.8.8.8", "53", "udp", " DNS")
	deny := ownedRule("deny", "172.17.0.2", "any", "", "", "")
	current := observed(t, "ufw route deny from 172.17.0.2 comment 'demo:012345abcdef'")
	changes, err := planFirewall(current, []Rule{allow, deny})
	if err != nil {
		t.Fatal(err)
	}
	if len(changes) != 3 {
		t.Fatalf("want allow add, deny delete, deny add; got %#v", changes)
	}
	if !reflect.DeepEqual(changes[0].args, allow.Args()) || changes[1].kind != "DELETE" || changes[2].kind != "ADD" {
		t.Fatalf("wrong recovery ordering: %#v", changes)
	}
	if changes[1].restore == nil || changes[2].restore == nil {
		t.Fatal("deny move lacks emergency restoration")
	}
}

func TestDenyMoveCannotExposeShadowedManualAllow(t *testing.T) {
	allow := ownedRule("allow", "172.17.0.2", "8.8.8.8", "53", "udp", " DNS")
	deny := ownedRule("deny", "172.17.0.2", "any", "", "", "")
	for _, manual := range []string{
		"ufw route allow from 172.17.0.2 to 10.0.0.0/8 comment 'manual network'",
		"ufw route limit from 172.17.0.2 to 10.0.0.0/8 port 443 proto tcp comment 'manual limit'",
		"ufw route allow in on eth0 from 172.17.0.2 to 10.0.0.0/8 comment 'manual interface'",
		"ufw route allow from 172.17.0.2 port 1024:65535 to 10.0.0.0/8 comment 'manual source ports'",
		"ufw route allow from 172.17.0.2 to 10.0.0.0/8 app 'WWW Full' comment 'manual profile'",
	} {
		for _, dryRun := range []bool{false, true} {
			snapshot := showAddedHeader + "ufw " + displayArgs(deny.Args()) + "\n" + manual
			reads, writes := 0, 0
			f := &Firewall{Run: func(_ context.Context, args ...string) ([]byte, error) {
				if len(args) == 2 && args[0] == "show" && args[1] == "added" {
					reads++
					return []byte(snapshot), nil
				}
				writes++
				return nil, errors.New("unexpected mutation")
			}}
			err := f.Reconcile(context.Background(), []Rule{allow, deny}, dryRun, nil)
			if err == nil || !strings.Contains(err.Error(), "adjust manual rule ordering") || reads != 1 || writes != 0 {
				t.Fatalf("shadowed manual allow was not protected (dryRun=%v): %s; err=%v reads=%d writes=%d", dryRun, manual, err, reads, writes)
			}
		}
	}
}

func TestDenyMovePreservesUnrelatedManualRules(t *testing.T) {
	allow := ownedRule("allow", "172.17.0.2", "8.8.8.8", "53", "udp", " DNS")
	deny := ownedRule("deny", "172.17.0.2", "any", "", "", "")
	for _, manual := range []string{
		"ufw allow from 172.17.0.2 to 10.0.0.0/8 comment 'host INPUT rule'",
		"ufw route allow from 172.17.0.3 to 10.0.0.0/8 comment 'different container'",
		"ufw route allow from 192.168.0.0/24 to any comment 'different source network'",
		"ufw route allow in on eth0 from 2001:db8::2 to any app 'WWW Full' comment 'different family'",
		"ufw route deny from 172.17.0.2 to 10.0.0.0/8 comment 'manual deny'",
	} {
		current := observed(t, "ufw "+displayArgs(deny.Args()), manual)
		changes, err := planFirewall(current, []Rule{allow, deny})
		if err != nil || len(changes) != 3 {
			t.Fatalf("unrelated manual rule blocked repair: %s; %#v, %v", manual, changes, err)
		}
	}
	// A manual allow that was already before the deny remains before it;
	// moving the deny does not newly expose that manual policy.
	current := observed(t,
		"ufw route allow from 172.17.0.2 to 10.0.0.0/8 comment 'already permitted'",
		"ufw "+displayArgs(deny.Args()),
	)
	if changes, err := planFirewall(current, []Rule{allow, deny}); err != nil || len(changes) != 3 {
		t.Fatalf("earlier manual rule blocked repair: %#v, %v", changes, err)
	}
}

func TestPlanPreservesLegacyIdentityAndNormalizesAnyAndIPv6(t *testing.T) {
	current := observed(t,
		"ufw route allow to 2001:0db8::2/128 port 443 proto tcp comment 'demo:012345abcdef Web'",
		"ufw route deny from 2001:db8::2 comment 'demo:012345abcdef'",
	)
	desired := []Rule{
		ownedRule("allow", "::/0", "2001:db8::2", "443", "tcp", " Web"),
		ownedRule("deny", "2001:db8::2", "any", "", "", ""),
	}
	changes, err := planFirewall(current, desired)
	if err != nil || len(changes) != 0 {
		t.Fatalf("equivalent rule changed: %#v, %v", changes, err)
	}
}

func TestPlanDeduplicatesDesiredAndRejectsConflictingOwners(t *testing.T) {
	rule := ownedRule("allow", "any", "172.17.0.2", "443", "tcp", "")
	changes, err := planFirewall(nil, []Rule{rule, rule})
	if err != nil || len(changes) != 1 {
		t.Fatalf("desired duplicate: %#v, %v", changes, err)
	}
	other := rule
	other.Comment = "ufw-docker-automated:abcdef012345 other"
	if _, err := planFirewall(nil, []Rule{rule, other}); err == nil {
		t.Fatal("conflicting desired owners accepted")
	}
}

// fakeUFW models selector-based updates and exact-comment deletion. It never
// starts processes or accesses the host firewall.
type fakeUFW struct {
	rules         []Rule
	foreign       []string
	calls         [][]string
	fail          func([]string) error
	readError     error
	skipMutations bool
}

func (u *fakeUFW) run(ctx context.Context, args ...string) ([]byte, error) {
	u.calls = append(u.calls, append([]string(nil), args...))
	if _, ok := ctx.Deadline(); !ok {
		return nil, errors.New("missing command deadline")
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	if len(args) == 2 && args[0] == "show" && args[1] == "added" {
		if u.readError != nil {
			return nil, u.readError
		}
		lines := append([]string(nil), u.foreign...)
		for _, rule := range u.rules {
			lines = append(lines, "ufw "+displayArgs(rule.Args()))
		}
		if len(lines) == 0 {
			lines = append(lines, "(None)")
		}
		return []byte(showAddedHeader + strings.Join(lines, "\n")), nil
	}
	if u.fail != nil {
		if err := u.fail(args); err != nil {
			return nil, err
		}
	}
	if u.skipMutations {
		return []byte("Skipping inserting existing rule"), nil
	}
	deleting := len(args) > 1 && args[1] == "delete"
	parseArgs := append([]string{"ufw"}, args...)
	if deleting {
		parseArgs = append([]string{"ufw", "route"}, args[2:]...)
	}
	entry, err := parseAddedRule(parseArgs)
	if err != nil {
		return nil, err
	}
	rule := entry.rule
	found := false
	for i := 0; i < len(u.rules); i++ {
		existing, err := NormalizeRule(u.rules[i])
		if err != nil {
			return nil, err
		}
		if selectorKey(existing) != selectorKey(rule) {
			continue
		}
		if deleting {
			if !found && existing.Action == rule.Action && existing.Comment == rule.Comment {
				u.rules = append(u.rules[:i], u.rules[i+1:]...)
				return []byte("Rule deleted"), nil
			}
		} else {
			u.rules[i] = rule
			found = true
		}
	}
	if !deleting && !found {
		u.rules = append(u.rules, rule)
	}
	return []byte("Rules updated"), nil
}

func TestReconcileRemovesStaleAddsMissingRepairsOrderAndIsIdempotent(t *testing.T) {
	allow := ownedRule("allow", "172.17.0.2", "8.8.8.8", "53", "udp", " DNS")
	deny := ownedRule("deny", "172.17.0.2", "any", "", "", "")
	stale := ownedRule("allow", "any", "172.17.0.99", "80", "tcp", " stale")
	u := &fakeUFW{rules: []Rule{deny, stale}, foreign: []string{"ufw allow 22/tcp comment 'SSH'"}}
	f := &Firewall{Run: u.run}
	desired := []Rule{allow, deny}
	if err := f.Reconcile(context.Background(), desired, false, nil); err != nil {
		t.Fatal(err)
	}
	if len(u.rules) != 2 || u.rules[0].Key() != allow.Key() || u.rules[1].Key() != deny.Key() {
		t.Fatalf("wrong final rules: %#v", u.rules)
	}
	u.calls = nil
	if err := f.Reconcile(context.Background(), desired, false, nil); err != nil {
		t.Fatal(err)
	}
	if len(u.calls) != 1 || u.calls[0][0] != "show" {
		t.Fatalf("second pass mutated firewall: %#v", u.calls)
	}
}

func TestChangedCommentAndDuplicateSelectorsConverge(t *testing.T) {
	wanted := ownedRule("allow", "any", "172.17.0.2", "443", "tcp", " New")
	old := wanted
	old.Comment = "demo:012345abcdef Old"
	duplicate := wanted
	duplicate.Comment = "demo:012345abcdef Duplicate"
	u := &fakeUFW{rules: []Rule{old, duplicate}}
	f := &Firewall{Run: u.run}
	if err := f.Reconcile(context.Background(), []Rule{wanted}, false, nil); err != nil {
		t.Fatal(err)
	}
	if len(u.rules) != 1 || u.rules[0].Key() != wanted.Key() {
		t.Fatalf("comment update left duplicates: %#v", u.rules)
	}
	u.calls = nil
	if err := f.Reconcile(context.Background(), []Rule{wanted}, false, nil); err != nil || len(u.calls) != 1 {
		t.Fatalf("second pass not idempotent: %v, %#v", err, u.calls)
	}
}

func TestDryRunUsesSameCommandsAndDoesNotMutate(t *testing.T) {
	allow := ownedRule("allow", "172.17.0.2", "8.8.8.8", "53", "udp", " DNS")
	deny := ownedRule("deny", "172.17.0.2", "any", "", "", "")
	u := &fakeUFW{rules: []Rule{deny}}
	f := &Firewall{Run: u.run}
	var preview, applied bytes.Buffer
	if err := f.Reconcile(context.Background(), []Rule{allow, deny}, true, &preview); err != nil {
		t.Fatal(err)
	}
	if len(u.calls) != 1 || len(u.rules) != 1 {
		t.Fatal("dry run changed rules")
	}
	if err := f.Reconcile(context.Background(), []Rule{allow, deny}, false, &applied); err != nil {
		t.Fatal(err)
	}
	dryCommands := strings.Split(preview.String(), "\n")
	applyCommands := strings.Split(applied.String(), "\n")
	for i := 0; i < len(dryCommands)-2; i++ {
		if strings.TrimPrefix(dryCommands[i], "DRY-RUN ") != applyCommands[i] {
			t.Fatalf("dry run differs from apply: %s / %s", dryCommands[i], applyCommands[i])
		}
	}
}

func TestReadFailureAndMalformedStateNeverDeleteRules(t *testing.T) {
	wanted := ownedRule("allow", "any", "172.17.0.2", "80", "tcp", "")
	for _, snapshot := range []string{"", showAddedHeader + "ufw route allow broken extra words", showAddedHeader + "ufw route deny from 172.17.0.2 comment 'unterminated"} {
		calls := 0
		f := &Firewall{Run: func(_ context.Context, args ...string) ([]byte, error) {
			calls++
			return []byte(snapshot), nil
		}}
		if err := f.Reconcile(context.Background(), []Rule{wanted}, false, nil); err == nil || calls != 1 {
			t.Fatalf("invalid state proceeded: %v, calls=%d", err, calls)
		}
	}
	u := &fakeUFW{readError: errors.New("permission denied")}
	if err := (&Firewall{Run: u.run}).Reconcile(context.Background(), nil, false, nil); err == nil || len(u.calls) != 1 {
		t.Fatalf("read failure proceeded: %v, %#v", err, u.calls)
	}
}

func TestFailedAllowDoesNotRemoveDenyAndRetryRecovers(t *testing.T) {
	allow := ownedRule("allow", "172.17.0.2", "8.8.8.8", "53", "udp", " DNS")
	deny := ownedRule("deny", "172.17.0.2", "any", "", "", "")
	u := &fakeUFW{rules: []Rule{deny}, fail: func(_ []string) error { return errors.New("iptables failed") }}
	f := &Firewall{Run: u.run}
	if err := f.Reconcile(context.Background(), []Rule{allow, deny}, false, nil); err == nil {
		t.Fatal("failure swallowed")
	}
	if len(u.calls) != 2 || len(u.rules) != 1 || u.rules[0].Action != "deny" {
		t.Fatalf("failed addition removed deny: %#v, %#v", u.calls, u.rules)
	}
	u.fail = nil
	if err := f.Reconcile(context.Background(), []Rule{allow, deny}, false, nil); err != nil {
		t.Fatalf("retry failed: %v", err)
	}
}

func TestFailedDenyMoveImmediatelyRestoresAndReturnsError(t *testing.T) {
	allow := ownedRule("allow", "172.17.0.2", "8.8.8.8", "53", "udp", " DNS")
	deny := ownedRule("deny", "172.17.0.2", "any", "", "", "")
	failed := false
	u := &fakeUFW{rules: []Rule{deny, allow}, fail: func(args []string) error {
		if args[1] == "deny" && !failed {
			failed = true
			return errors.New("temporary deny update failure")
		}
		return nil
	}}
	f := &Firewall{Run: u.run}
	if err := f.Reconcile(context.Background(), []Rule{allow, deny}, false, nil); err == nil {
		t.Fatal("move failure swallowed")
	}
	if len(u.rules) != 2 || u.rules[1].Action != "deny" || len(u.calls) != 4 {
		t.Fatalf("deny not restored immediately: %#v / %#v", u.rules, u.calls)
	}
}

type failSecondWrite struct{ count int }

func (w *failSecondWrite) Write(p []byte) (int, error) {
	w.count++
	if w.count == 2 {
		return 0, errors.New("broken output pipe")
	}
	return len(p), nil
}

func TestDenyRestoredIfOutputFailsAfterDelete(t *testing.T) {
	allow := ownedRule("allow", "172.17.0.2", "8.8.8.8", "53", "udp", " DNS")
	deny := ownedRule("deny", "172.17.0.2", "any", "", "", "")
	u := &fakeUFW{rules: []Rule{deny, allow}}
	f := &Firewall{Run: u.run}
	if err := f.Reconcile(context.Background(), []Rule{allow, deny}, false, &failSecondWrite{}); err == nil {
		t.Fatal("output failure swallowed")
	}
	if len(u.rules) != 2 || u.rules[1].Action != "deny" {
		t.Fatalf("output failure left deny absent: %#v", u.rules)
	}
}

func TestRestorationFailureReported(t *testing.T) {
	allow := ownedRule("allow", "172.17.0.2", "8.8.8.8", "53", "udp", " DNS")
	deny := ownedRule("deny", "172.17.0.2", "any", "", "", "")
	u := &fakeUFW{rules: []Rule{deny, allow}, fail: func(args []string) error {
		if args[1] == "deny" {
			return errors.New("persistent deny update failure")
		}
		return nil
	}}
	if err := (&Firewall{Run: u.run}).Reconcile(context.Background(), []Rule{allow, deny}, false, nil); err == nil || !strings.Contains(err.Error(), "restoring moved deny also failed") {
		t.Fatalf("restore failure unreported: %v", err)
	}
}

func TestSuccessfulExitWithoutMutationDoesNotClaimConvergence(t *testing.T) {
	u := &fakeUFW{skipMutations: true}
	f := &Firewall{Run: u.run}
	wanted := ownedRule("allow", "any", "172.17.0.2", "80", "tcp", "")
	if err := f.Reconcile(context.Background(), []Rule{wanted}, false, nil); err == nil || !strings.Contains(err.Error(), "not converged") {
		t.Fatalf("skipped update accepted: %v", err)
	}
}

func TestInjectionPayloadRemainsOneArgument(t *testing.T) {
	payload := " $(touch /tmp/DO-NOT-CREATE); `id` \"quoted\" \\tail"
	stale := ownedRule("allow", "any", "172.17.0.2", "80", "tcp", payload)
	u := &fakeUFW{rules: []Rule{stale}}
	if err := (&Firewall{Run: u.run}).Reconcile(context.Background(), nil, false, nil); err != nil {
		t.Fatal(err)
	}
	if len(u.calls) != 3 || u.calls[1][len(u.calls[1])-1] != stale.Comment {
		t.Fatalf("payload split or interpreted: %#v", u.calls)
	}
	words, err := splitUFWLine(`ufw route allow to 172.17.0.2 comment "literal \$value and \` + "`" + `value\` + "`" + ` and \\path"`)
	if err != nil || words[len(words)-1] != "literal $value and `value` and \\path" {
		t.Fatalf("double quote parsing: %#v, %v", words, err)
	}
}

func TestCommandsHaveBoundedContexts(t *testing.T) {
	f := &Firewall{CommandTimeout: 10 * time.Millisecond, Run: func(ctx context.Context, _ ...string) ([]byte, error) {
		<-ctx.Done()
		return nil, ctx.Err()
	}}
	if err := f.Reconcile(context.Background(), nil, false, nil); !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("unbounded command: %v", err)
	}
}

func TestOverlapChecksAddressFamilyAndPorts(t *testing.T) {
	tests := []struct {
		a, b    Rule
		overlap bool
	}{
		{Rule{From: "172.17.0.2", To: "any"}, Rule{From: "any", To: "172.17.0.3", Port: "80", Proto: "tcp"}, true},
		{Rule{From: "172.17.0.2", To: "any"}, Rule{From: "2001:db8::2", To: "any"}, false},
		{Rule{From: "172.17.0.2", To: "any"}, Rule{From: "any", To: "2001:db8::2"}, false},
		{Rule{From: "10.0.0.0/24", Port: "80:90"}, Rule{From: "10.0.0.2", Port: "53,85"}, true},
		{Rule{Port: "80:90", Proto: "tcp"}, Rule{Port: "85", Proto: "udp"}, false},
		{Rule{Port: "80:90"}, Rule{Port: "91"}, false},
	}
	for _, test := range tests {
		if got := rulesOverlap(test.a, test.b); got != test.overlap {
			t.Fatalf("overlap(%#v, %#v) = %v", test.a, test.b, got)
		}
	}
}
