package ufwhandler

import (
	"bytes"
	"context"
	"fmt"
	"path/filepath"
	"testing"

	"github.com/docker/docker/api/types/container"
	"github.com/docker/docker/api/types/network"
	"github.com/docker/go-connections/nat"
)

// Reproduce the deployed labels and legacy rule verbatim. A comment migration
// or IPv4 wildcard normalization must never delete this matching allow rule.
func TestNginxLegacyRuleDryRun(t *testing.T) {
	const legacyRule = "ufw route allow proto tcp from any to 172.30.0.6 port 80 comment knihostroj-nginx:2007ae7cbac3"
	const deletedRule = "DRY-RUN DELETE ufw route delete allow proto tcp from any to 172.30.0.6 port 80 comment knihostroj-nginx:2007ae7cbac3\n"
	tests := []struct {
		name       string
		bindings   nat.PortMap
		wantRules  int
		wantDryRun string
	}{
		{
			name:       "public HTTP retains legacy rule",
			bindings:   nat.PortMap{"80/tcp": {{HostIP: "0.0.0.0", HostPort: "80"}}},
			wantRules:  1,
			wantDryRun: "Dry run: 0 command(s); no rules changed.\n",
		},
		{
			name:       "different host port still retains target 80",
			bindings:   nat.PortMap{"80/tcp": {{HostIP: "0.0.0.0", HostPort: "8082"}}},
			wantRules:  1,
			wantDryRun: "Dry run: 0 command(s); no rules changed.\n",
		},
		{
			name:       "IPv6 host publication retains IPv4 target rule",
			bindings:   nat.PortMap{"80/tcp": {{HostIP: "::", HostPort: "80"}}},
			wantRules:  1,
			wantDryRun: "Dry run: 0 command(s); no rules changed.\n",
		},
		{
			name:       "exposed without publication removes rule",
			bindings:   nat.PortMap{"80/tcp": nil},
			wantDryRun: deletedRule + "Dry run: 1 command(s); no rules changed.\n",
		},
		{
			name:       "local publication removes routed rule",
			bindings:   nat.PortMap{"80/tcp": {{HostIP: "127.0.0.1", HostPort: "12002"}}},
			wantDryRun: deletedRule + "Dry run: 1 command(s); no rules changed.\n",
		},
		{
			name:       "label target absent from published ports removes rule",
			bindings:   nat.PortMap{"8082/tcp": {{HostIP: "0.0.0.0", HostPort: "80"}}},
			wantDryRun: deletedRule + "Dry run: 1 command(s); no rules changed.\n",
		},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			inspected := container.InspectResponse{
				ContainerJSONBase: &container.ContainerJSONBase{
					ID:    "2007ae7cbac3045a93836052372bc1f1b2b076dc32fdfc30347e8b7b27503ea9",
					Name:  "/knihostroj-nginx",
					State: &container.State{Running: true, Status: "running"},
				},
				Config: &container.Config{Labels: map[string]string{
					"UFW_MANAGED":    "TRUE",
					"UFW_ALLOW_FROM": "0.0.0.0/0-80",
				}},
				NetworkSettings: &container.NetworkSettings{
					NetworkSettingsBase: container.NetworkSettingsBase{Ports: test.bindings},
					Networks: map[string]*network.EndpointSettings{
						"knihostroj_default": {IPAddress: "172.30.0.6"},
					},
				},
			}
			desired, err := DesiredRules([]container.InspectResponse{inspected})
			if err != nil {
				t.Fatal(err)
			}
			if len(desired) != test.wantRules {
				t.Fatalf("desired rules = %+v, want %d", desired, test.wantRules)
			}
			if test.wantRules == 1 {
				want := Rule{Action: "allow", From: "any", To: "172.30.0.6", Port: "80", Proto: "tcp", Comment: "knihostroj-nginx:2007ae7cbac3"}
				if desired[0].Key() != want.Key() {
					t.Fatalf("desired rule %+v does not match legacy rule %+v", desired[0], want)
				}
			}

			// Go through Docker discovery and the production firewall planner.
			// The only allowed UFW command is the read; unexpected mutations
			// fail without ever starting a process or touching the host firewall.
			calls := 0
			firewall := &Firewall{Run: func(_ context.Context, args ...string) ([]byte, error) {
				calls++
				if len(args) != 2 || args[0] != "show" || args[1] != "added" {
					return nil, fmt.Errorf("dry run attempted a firewall mutation: %v", args)
				}
				return []byte(showAddedHeader + legacyRule + "\n"), nil
			}}
			source := snapshotSource{
				list: func(context.Context, container.ListOptions) ([]container.Summary, error) {
					return []container.Summary{{ID: inspected.ID}}, nil
				},
				inspect: func(_ context.Context, id string) (container.InspectResponse, error) {
					if id != inspected.ID {
						return container.InspectResponse{}, fmt.Errorf("unexpected container %s", id)
					}
					return inspected, nil
				},
			}
			var output bytes.Buffer
			reconciler := &Reconciler{
				Docker: source, Firewall: firewall,
				LockFile: filepath.Join(t.TempDir(), "lock"), Output: &output,
			}
			if err := reconciler.Reconcile(context.Background(), true); err != nil {
				t.Fatal(err)
			}
			if calls != 1 {
				t.Fatalf("UFW commands = %d, want exactly one read", calls)
			}
			if output.String() != test.wantDryRun {
				t.Fatalf("dry run:\n%s\nwant:\n%s", output.String(), test.wantDryRun)
			}
		})
	}
}
