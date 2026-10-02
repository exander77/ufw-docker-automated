package ufwhandler

import (
	"os"
	"path/filepath"
	"reflect"
	"sort"
	"strings"
	"testing"

	"github.com/docker/docker/api/types/container"
	"github.com/docker/docker/api/types/network"
	"github.com/docker/go-connections/nat"
	"github.com/patrickmn/go-cache"
)

func TestCreateUfwRuleInbound(t *testing.T) {
	tests := []struct {
		name         string
		allowFrom    string
		wantCommands string
		wantV4       []UfwRule
		wantV6       []UfwRule
	}{
		{
			name:      "explicit ports match published container ports and address families",
			allowFrom: "192.0.2.1-80;2001:db8:1::/64-53;198.51.100.1-443;2001:db8:2::1-443",
			wantCommands: `ufw route allow proto tcp from 192.0.2.1 to 172.18.0.2 port 80 comment web:0123456789ab
ufw route allow proto tcp from 192.0.2.1 to 172.19.0.2 port 80 comment web:0123456789ab
ufw route allow proto udp from 2001:db8:1::/64 to fd00:1::2 port 53 comment web:0123456789ab
ufw route allow proto udp from 2001:db8:1::/64 to fd00:2::2 port 53 comment web:0123456789ab`,
			wantV4: []UfwRule{{CIDR: "192.0.2.1", Port: "80", Proto: "tcp"}},
			wantV6: []UfwRule{{CIDR: "2001:db8:1::/64", Port: "53", Proto: "udp"}},
		},
		{
			name: "no label allows published ports on both address families",
			wantCommands: `ufw route allow proto tcp from any to 172.18.0.2 port 80 comment web:0123456789ab
ufw route allow proto tcp from any to 172.19.0.2 port 80 comment web:0123456789ab
ufw route allow proto tcp from any to fd00:1::2 port 80 comment web:0123456789ab
ufw route allow proto tcp from any to fd00:2::2 port 80 comment web:0123456789ab
ufw route allow proto udp from any to 172.18.0.2 port 53 comment web:0123456789ab
ufw route allow proto udp from any to 172.19.0.2 port 53 comment web:0123456789ab
ufw route allow proto udp from any to fd00:1::2 port 53 comment web:0123456789ab
ufw route allow proto udp from any to fd00:2::2 port 53 comment web:0123456789ab`,
			wantV4: []UfwRule{{CIDR: "any", Port: "53", Proto: "udp"}, {CIDR: "any", Port: "80", Proto: "tcp"}},
			wantV6: []UfwRule{{CIDR: "any", Port: "53", Proto: "udp"}, {CIDR: "any", Port: "80", Proto: "tcp"}},
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			fakeBin := t.TempDir()
			commandLog := filepath.Join(fakeBin, "commands")
			if err := os.WriteFile(filepath.Join(fakeBin, "sudo"), []byte("#!/bin/sh\nprintf '%s\\n' \"$*\" >> \"$UFW_TEST_COMMANDS\"\n"), 0700); err != nil {
				t.Fatal(err)
			}
			t.Setenv("PATH", fakeBin)
			t.Setenv("UFW_TEST_COMMANDS", commandLog)

			inspected := &container.InspectResponse{
				ContainerJSONBase: &container.ContainerJSONBase{
					ID:   "0123456789abcdef",
					Name: "/web",
					HostConfig: &container.HostConfig{PortBindings: nat.PortMap{
						"80/tcp":  {{HostPort: "8080"}},
						"53/udp":  {{HostPort: "5353"}},
						"443/tcp": nil,
					}},
				},
				Config: &container.Config{Labels: map[string]string{"UFW_ALLOW_FROM": tt.allowFrom}},
				NetworkSettings: &container.NetworkSettings{Networks: map[string]*network.EndpointSettings{
					"dual": {IPAddress: "172.18.0.2", GlobalIPv6Address: "fd00:1::2"},
					"v4":   {IPAddress: "172.19.0.2"},
					"v6":   {GlobalIPv6Address: "fd00:2::2"},
				}},
			}
			ch := make(chan *container.InspectResponse, 1)
			ch <- inspected
			close(ch)
			tracked := cache.New(cache.NoExpiration, 0)
			CreateUfwRule(ch, tracked)

			output, err := os.ReadFile(commandLog)
			if err != nil {
				t.Fatal(err)
			}
			gotCommands := strings.Split(strings.TrimSpace(string(output)), "\n")
			wantCommands := strings.Split(tt.wantCommands, "\n")
			sort.Strings(gotCommands)
			sort.Strings(wantCommands)
			if !reflect.DeepEqual(gotCommands, wantCommands) {
				t.Errorf("commands = %q, want %q", gotCommands, wantCommands)
			}

			value, found := tracked.Get("0123456789ab")
			if !found {
				t.Fatal("container was not cached")
			}
			cached := value.(*TrackedContainer)
			for _, family := range []struct {
				name string
				got  []UfwRule
				want []UfwRule
			}{
				{"IPv4", cached.UfwInboundRulesV4, tt.wantV4},
				{"IPv6", cached.UfwInboundRulesV6, tt.wantV6},
			} {
				sort.Slice(family.got, func(i, j int) bool { return family.got[i].Port < family.got[j].Port })
				if !reflect.DeepEqual(family.got, family.want) {
					t.Errorf("cached %s rules = %+v, want %+v", family.name, family.got, family.want)
				}
			}
		})
	}
}
