package ufwhandler

import (
	"reflect"
	"strings"
	"testing"

	"github.com/docker/docker/api/types/container"
	"github.com/docker/docker/api/types/network"
	"github.com/docker/go-connections/nat"
)

func ruleContainer() container.InspectResponse {
	return container.InspectResponse{
		ContainerJSONBase: &container.ContainerJSONBase{
			ID: "0123456789abcdef", Name: "/web",
			State: &container.State{Running: true, Status: "running"},
			HostConfig: &container.HostConfig{PortBindings: nat.PortMap{
				"80/tcp": {{HostPort: "8080"}}, "53/udp": {{HostPort: "5353"}}, "443/tcp": nil,
			}},
		},
		Config: &container.Config{Labels: map[string]string{"UFW_MANAGED": "TRUE"}},
		NetworkSettings: &container.NetworkSettings{Networks: map[string]*network.EndpointSettings{
			"dual": {IPAddress: "172.18.0.2", GlobalIPv6Address: "fd00:1::2"},
			"v4":   {IPAddress: "172.19.0.2"}, "v6": {GlobalIPv6Address: "fd00:2::2"}, "empty": nil,
		}},
	}
}

func TestDesiredRulesInbound(t *testing.T) {
	for _, tt := range []struct {
		name, label string
		count       int
		check       func(*testing.T, Rule)
	}{
		{"default publication", "", 8, func(t *testing.T, rule Rule) {
			if rule.From != "any" || rule.Port == "443" {
				t.Errorf("unexpected rule %+v", rule)
			}
		}},
		{"specific published ports", "192.0.2.1-80;2001:db8:1::/64-53;198.51.100.1-443;2001:db8:2::1-443", 4, func(t *testing.T, rule Rule) {
			if rule.Port == "443" || (strings.Contains(rule.From, ":") != strings.Contains(rule.To, ":")) {
				t.Errorf("unpublished port or crossed families: %+v", rule)
			}
		}},
		{"comment without port", "192.0.2.1-office-west", 4, func(t *testing.T, rule Rule) {
			if !strings.HasSuffix(rule.Comment, " office-west") {
				t.Errorf("missing comment: %+v", rule)
			}
		}},
		{"port with hyphenated comment", "192.0.2.1-80-office-west-api;192.0.2.2-443-hidden", 2, func(t *testing.T, rule Rule) {
			if rule.Port != "80" || !strings.HasSuffix(rule.Comment, " office-west-api") {
				t.Errorf("unexpected rule: %+v", rule)
			}
		}},
		{"IPv4 wildcard stays IPv4", "0.0.0.0/0", 4, func(t *testing.T, rule Rule) {
			if strings.Contains(rule.To, ":") {
				t.Errorf("IPv4 label allowed IPv6: %+v", rule)
			}
		}},
		{"IPv6 wildcard stays IPv6", "::/0", 4, func(t *testing.T, rule Rule) {
			if !strings.Contains(rule.To, ":") {
				t.Errorf("IPv6 label allowed IPv4: %+v", rule)
			}
		}},
	} {
		t.Run(tt.name, func(t *testing.T) {
			inspected := ruleContainer()
			inspected.Config.Labels["UFW_ALLOW_FROM"] = tt.label
			rules, err := DesiredRules([]container.InspectResponse{inspected})
			if err != nil {
				t.Fatal(err)
			}
			if len(rules) != tt.count {
				t.Fatalf("got %d rules, want %d: %+v", len(rules), tt.count, rules)
			}
			for _, rule := range rules {
				if !ManagedComment(rule.Comment) {
					t.Errorf("comment is not owned: %q", rule.Comment)
				}
				tt.check(t, rule)
			}
		})
	}
}

func TestDesiredRulesUsesLivePublishedPorts(t *testing.T) {
	inspected := ruleContainer()
	inspected.NetworkSettings.Ports = nat.PortMap{"9000/tcp": {{HostPort: "32000"}}, "80/tcp": nil}
	rules, err := DesiredRules([]container.InspectResponse{inspected})
	if err != nil {
		t.Fatal(err)
	}
	if len(rules) != 4 {
		t.Fatalf("rules = %+v", rules)
	}
	for _, rule := range rules {
		if rule.Port != "9000" {
			t.Errorf("used configuration instead of live publication: %+v", rule)
		}
	}
	inspected.NetworkSettings.Ports = nat.PortMap{}
	rules, err = DesiredRules([]container.InspectResponse{inspected})
	if err != nil || len(rules) != 0 {
		t.Fatalf("empty live ports fell back to stale configuration: %+v, %v", rules, err)
	}
}

func TestDesiredRulesHonorsLocalOnlyPortBindings(t *testing.T) {
	for _, hostIP := range []string{"127.0.0.1", "127.1.2.3", "::1", "::ffff:127.0.0.1"} {
		t.Run(hostIP, func(t *testing.T) {
			inspected := ruleContainer()
			inspected.NetworkSettings.Ports = nat.PortMap{"80/tcp": {{HostIP: hostIP, HostPort: "8080"}}}
			inspected.Config.Labels["UFW_DENY_OUT"] = "TRUE"
			rules, err := DesiredRules([]container.InspectResponse{inspected})
			if err != nil || len(rules) != 4 {
				t.Fatalf("want outbound denies only: %+v, %v", rules, err)
			}
			for _, rule := range rules {
				if rule.Action != "deny" {
					t.Errorf("local publication opened routed access: %+v", rule)
				}
			}
		})
	}
	inspected := ruleContainer()
	inspected.NetworkSettings.Ports = nat.PortMap{"80/tcp": {{HostIP: "::1", HostPort: "8080"}, {HostIP: "::", HostPort: "8080"}}}
	rules, err := DesiredRules([]container.InspectResponse{inspected})
	if err != nil || len(rules) != 4 {
		t.Fatalf("public IPv6 publication can proxy IPv4: %+v, %v", rules, err)
	}
}

func TestDesiredRulesOutboundOrderingAndFamilies(t *testing.T) {
	inspected := ruleContainer()
	inspected.NetworkSettings.Ports = nat.PortMap{}
	inspected.Config.Labels["UFW_DENY_OUT"] = "true"
	inspected.Config.Labels["UFW_ALLOW_TO"] = "8.8.8.8-53-public-dns;192.0.2.0/24-internal-office;2001:db8::53-53-v6-dns"
	rules, err := DesiredRules([]container.InspectResponse{inspected})
	if err != nil {
		t.Fatal(err)
	}
	if len(rules) != 10 {
		t.Fatalf("want 6 allows plus 4 denies, got %+v", rules)
	}
	seenDeny := false
	for _, rule := range rules {
		if rule.From == "" {
			t.Fatal("empty container address")
		}
		if rule.Action == "deny" {
			seenDeny = true
			continue
		}
		if seenDeny {
			t.Errorf("allow appears after deny: %+v", rules)
		}
		if strings.Contains(rule.From, ":") != strings.Contains(rule.To, ":") {
			t.Errorf("crossed families: %+v", rule)
		}
		if rule.Proto != "" {
			t.Errorf("outbound protocol should cover tcp and udp: %+v", rule)
		}
	}
}

func TestDesiredRulesIPv6OnlyDoesNotEmitEmptyAddresses(t *testing.T) {
	inspected := ruleContainer()
	inspected.NetworkSettings.Networks = map[string]*network.EndpointSettings{"v6": {GlobalIPv6Address: "fd00::2"}, "empty": {}, "nil": nil}
	inspected.Config.Labels["UFW_DENY_OUT"] = "TRUE"
	rules, err := DesiredRules([]container.InspectResponse{inspected})
	if err != nil {
		t.Fatal(err)
	}
	if len(rules) != 3 {
		t.Fatalf("want 2 allows and 1 deny, got %+v", rules)
	}
	for _, rule := range rules {
		if rule.From == "" || rule.To == "" || (!strings.Contains(rule.From, ":") && !strings.Contains(rule.To, ":")) {
			t.Errorf("invalid IPv6 rule: %+v", rule)
		}
	}
}

func TestDesiredRulesIgnoreStoppedRestartingUnmanaged(t *testing.T) {
	for _, tt := range []struct {
		name   string
		change func(*container.InspectResponse)
	}{
		{"stopped", func(c *container.InspectResponse) { c.State.Running = false }},
		{"restarting", func(c *container.InspectResponse) { c.State.Restarting = true }},
		{"restarting status", func(c *container.InspectResponse) { c.State.Status = "restarting" }},
		{"dead", func(c *container.InspectResponse) { c.State.Dead = true }},
		{"unmanaged", func(c *container.InspectResponse) { c.Config.Labels = nil }},
		{"explicitly unmanaged", func(c *container.InspectResponse) { c.Config.Labels["UFW_MANAGED"] = " false " }},
	} {
		t.Run(tt.name, func(t *testing.T) {
			inspected := ruleContainer()
			tt.change(&inspected)
			inspected.NetworkSettings = nil
			rules, err := DesiredRules([]container.InspectResponse{inspected})
			if err != nil || len(rules) != 0 {
				t.Fatalf("ignored container returned %+v, %v", rules, err)
			}
		})
	}
}

func TestDesiredRulesRejectIncompleteManagedInspection(t *testing.T) {
	for _, tt := range []struct {
		name   string
		change func(*container.InspectResponse)
	}{
		{"nil base", func(c *container.InspectResponse) { c.ContainerJSONBase = nil }},
		{"nil state", func(c *container.InspectResponse) { c.State = nil }},
		{"nil config", func(c *container.InspectResponse) { c.Config = nil }},
		{"nil networks", func(c *container.InspectResponse) { c.NetworkSettings = nil }},
		{"empty networks", func(c *container.InspectResponse) { c.NetworkSettings.Networks = nil }},
		{"empty endpoint", func(c *container.InspectResponse) {
			c.NetworkSettings.Networks = map[string]*network.EndpointSettings{"empty": {}}
		}},
		{"short ID", func(c *container.InspectResponse) { c.ID = "abcd" }},
		{"invalid ID", func(c *container.InspectResponse) { c.ID = "0123456789azz" }},
		{"missing name", func(c *container.InspectResponse) { c.Name = "" }},
		{"invalid name", func(c *container.InspectResponse) { c.Name = "/web wrong" }},
		{"host network", func(c *container.InspectResponse) { c.HostConfig.NetworkMode = "host" }},
		{"shared network", func(c *container.InspectResponse) { c.HostConfig.NetworkMode = "container:other" }},
		{"none network", func(c *container.InspectResponse) { c.HostConfig.NetworkMode = "none" }},
		{"invalid address", func(c *container.InspectResponse) { c.NetworkSettings.Networks["dual"].IPAddress = "bad" }},
		{"unspecified address", func(c *container.InspectResponse) { c.NetworkSettings.Networks["dual"].IPAddress = "0.0.0.0" }},
		{"wrong family", func(c *container.InspectResponse) { c.NetworkSettings.Networks["dual"].IPAddress = "fd00::2" }},
		{"unsupported protocol", func(c *container.InspectResponse) {
			c.NetworkSettings.Ports = nat.PortMap{"80/sctp": {{HostPort: "80"}}}
		}},
		{"invalid published port", func(c *container.InspectResponse) {
			c.NetworkSettings.Ports = nat.PortMap{"65536/tcp": {{HostPort: "80"}}}
		}},
		{"invalid deny label", func(c *container.InspectResponse) { c.Config.Labels["UFW_DENY_OUT"] = "TURE" }},
		{"invalid managed label", func(c *container.InspectResponse) { c.Config.Labels["UFW_MANAGED"] = "TURE" }},
	} {
		t.Run(tt.name, func(t *testing.T) {
			inspected := ruleContainer()
			tt.change(&inspected)
			rules, err := DesiredRules([]container.InspectResponse{ruleContainer(), inspected})
			if err == nil || rules != nil {
				t.Fatalf("incomplete snapshot returned %+v, %v", rules, err)
			}
		})
	}
}

func TestDesiredRulesRejectMalformedLabelsBeforeAnyRules(t *testing.T) {
	for _, label := range []string{"bad", "192.0.2.1-0", "192.0.2.1-65536", "192.0.2.1--80", "192.0.2.1-80-", "192.0.2.1;", "192.0.2.1-a\nb", "192.0.2.1-a\tb", "192.0.2.1-a\u0085b", "192.0.2.1-owner's"} {
		for _, key := range []string{"UFW_ALLOW_FROM", "UFW_ALLOW_TO"} {
			t.Run(key+"/"+label, func(t *testing.T) {
				inspected := ruleContainer()
				inspected.Config.Labels[key] = label
				rules, err := DesiredRules([]container.InspectResponse{ruleContainer(), inspected})
				if err == nil || rules != nil {
					t.Fatalf("malformed label returned %+v, %v", rules, err)
				}
			})
		}
	}
}

func TestDesiredRulesRebuildAfterRestartAndDeduplicate(t *testing.T) {
	inspected := ruleContainer()
	inspected.Config.Labels["UFW_ALLOW_FROM"] = "192.0.2.1-80-Z;192.0.2.1/32-80-A;192.0.2.1-80-A"
	inspected.NetworkSettings.Networks["duplicate"] = inspected.NetworkSettings.Networks["dual"]
	first, err := DesiredRules([]container.InspectResponse{inspected})
	if err != nil {
		t.Fatal(err)
	}
	if len(first) != 2 || !strings.HasSuffix(first[0].Comment, " A") {
		t.Fatalf("not semantically deduplicated: %+v", first)
	}
	for i := 0; i < 10; i++ {
		next, err := DesiredRules([]container.InspectResponse{inspected, inspected})
		if err != nil || !reflect.DeepEqual(first, next) {
			t.Fatalf("unstable desired state: %+v, %v", next, err)
		}
	}
	inspected.State.Restarting = true
	stopped, err := DesiredRules([]container.InspectResponse{inspected})
	if err != nil || len(stopped) != 0 {
		t.Fatalf("restarting returned %+v, %v", stopped, err)
	}
	inspected.State.Restarting = false
	inspected.NetworkSettings.Networks["dual"].IPAddress = "172.18.0.10"
	restarted, err := DesiredRules([]container.InspectResponse{inspected})
	if err != nil || len(restarted) != len(first) {
		t.Fatalf("rules missing on restart: %+v, %v", restarted, err)
	}
	for _, rule := range restarted {
		if rule.To == "172.18.0.2" {
			t.Errorf("retained stale address: %+v", rule)
		}
	}
}

func TestDesiredRulesOlderEngineAddressesAndNilHostConfig(t *testing.T) {
	inspected := ruleContainer()
	inspected.NetworkSettings.Networks = nil
	inspected.NetworkSettings.IPAddress = "172.17.0.2"
	inspected.NetworkSettings.Ports = nat.PortMap{"80/tcp": {{HostPort: "8080"}}}
	inspected.HostConfig = nil
	rules, err := DesiredRules([]container.InspectResponse{inspected})
	if err != nil || len(rules) != 1 || rules[0].To != "172.17.0.2" {
		t.Fatalf("legacy network failed: %+v, %v", rules, err)
	}
}

func TestManagedCommentOwnership(t *testing.T) {
	for _, comment := range []string{"web:0123456789ab", "web-one.2:0123456789ab office west", "ufw-docker-automated:0123456789ab web", "ufw-docker-automated:0123456789ab web office-west"} {
		if !ManagedComment(comment) {
			t.Errorf("owned comment rejected: %q", comment)
		}
	}
	for _, comment := range []string{"", "admin", "foo:bar", "web:0123456789abextra", "web:0123456789ab;evil", "some text web:0123456789ab", "ufw-docker-automated:0123456789ab", "ufw-docker-automated:0123456789ab web/other", "ufw-docker-automated:0123456789ab web\nother", "web:0123456789ab "} {
		if ManagedComment(comment) {
			t.Errorf("foreign comment claimed: %q", comment)
		}
	}
}

func TestDesiredRulesPreservesLongNamesAndComments(t *testing.T) {
	inspected := ruleContainer()
	name := "web-" + strings.Repeat("a", 160)
	comment := strings.Repeat("long-description-", 30)
	inspected.Name = "/" + name
	inspected.Config.Labels["UFW_ALLOW_FROM"] = "192.0.2.1-80-" + comment
	rules, err := DesiredRules([]container.InspectResponse{inspected})
	if err != nil || len(rules) != 2 {
		t.Fatalf("valid long comments were rejected: %+v, %v", rules, err)
	}
	for _, rule := range rules {
		if !strings.HasSuffix(rule.Comment, name+" "+comment) || !ManagedComment(rule.Comment) {
			t.Errorf("long comment changed or lost ownership: %+v", rule)
		}
		legacy := rule
		legacy.Comment = name + ":0123456789ab " + comment
		if !ManagedComment(legacy.Comment) || legacy.Key() != rule.Key() {
			t.Errorf("long legacy comment lost ownership/equivalence: %q", legacy.Comment)
		}
	}
}

func TestRuleCanonicalKeysAndArguments(t *testing.T) {
	legacy := Rule{Action: "allow", From: "192.0.2.99/24", To: "172.18.0.2/32", Port: "080", Proto: "TCP", Comment: "web:0123456789ab LAN"}
	modern := Rule{Action: "allow", From: "192.0.2.0/24", To: "172.18.0.2", Port: "80", Proto: "tcp", Comment: "ufw-docker-automated:0123456789ab web LAN"}
	if legacy.Key() != modern.Key() {
		t.Errorf("equivalent rules have different keys: %q != %q", legacy.Key(), modern.Key())
	}
	modern.Comment = "other comment"
	if legacy.MatchKey() != modern.MatchKey() || legacy.Key() == modern.Key() {
		t.Error("comment comparison is incorrect")
	}
	quoted := Rule{Action: "allow", From: "any", To: "172.18.0.2", Port: "80", Proto: "tcp", Comment: `literal $(touch /tmp/no) "quote"`}
	if _, err := NormalizeRule(quoted); err != nil {
		t.Fatal(err)
	}
	want := []string{"route", "allow", "proto", "tcp", "from", "any", "to", "172.18.0.2", "port", "80", "comment", quoted.Comment}
	if !reflect.DeepEqual(quoted.Args(), want) {
		t.Fatalf("argv lost literal comment: %q", quoted.Args())
	}
	v6, err := NormalizeRule(Rule{Action: "deny", From: "fd00:0000::2/128", To: "::/0", Proto: "any", Port: "any"})
	if err != nil || v6.From != "fd00::2" || v6.To != "any" || v6.Proto != "" || v6.Port != "" {
		t.Fatalf("bad IPv6 normalization: %+v, %v", v6, err)
	}
}

func TestNormalizeRuleRejectsInvalidSelectors(t *testing.T) {
	for _, rule := range []Rule{
		{Action: "execute"}, {Action: "allow", From: "bad"}, {Action: "deny", From: "192.0.2.1", To: "fd00::2"},
		{Action: "allow", Port: "0"}, {Action: "allow", Port: "1;2"}, {Action: "allow", Proto: "sctp"},
		{Action: "allow", Comment: "bad\ncomment"}, {Action: "allow", Comment: "owner's"},
	} {
		if _, err := NormalizeRule(rule); err == nil {
			t.Errorf("invalid rule accepted: %+v", rule)
		}
	}
}
