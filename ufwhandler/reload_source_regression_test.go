package ufwhandler

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"path/filepath"
	"reflect"
	"strings"
	"testing"

	"github.com/docker/docker/api/types/container"
	"github.com/docker/docker/api/types/network"
	"github.com/docker/go-connections/nat"
)

// Reproduce an edited Compose source while the inspected container still has
// its original labels. Each pass must render the current policy, preserve
// matching legacy rules, and target the running container's port after DNAT.
func TestReloadAddsNewComposeSourceWithoutRecreatingContainer(t *testing.T) {
	const (
		id      = "27393b2ef4ac"
		name    = "mysql-mysql-megaksiazkipl-master-1"
		service = "mysql-megaksiazkipl-master"
		initial = "109.248.251.192/27;3.127.3.40;18.198.100.128;35.157.36.92;88.102.249.125"
		newIP   = "85.163.123.205"
	)
	for _, format := range []string{"JSON", "YAML"} {
		t.Run(format, func(t *testing.T) {
			c := composeTestContainer(t)
			c.ContainerJSONBase = &container.ContainerJSONBase{
				ID: id, Name: "/" + name, State: &container.State{Running: true},
			}
			c.Config.Labels[composeServiceLabel] = service
			c.Config.Labels["UFW_ALLOW_FROM"] = initial
			delete(c.Config.Labels, "UFW_DENY_OUT")
			delete(c.Config.Labels, "UFW_ALLOW_TO")
			c.NetworkSettings = &container.NetworkSettings{
				NetworkSettingsBase: container.NetworkSettingsBase{
					Ports: nat.PortMap{"3306/tcp": {{HostIP: "0.0.0.0", HostPort: "3312"}}},
				},
				Networks: map[string]*network.EndpointSettings{"mysql": {IPAddress: "172.19.0.8"}},
			}
			source := sourceFor(c)
			source.list = func(context.Context, container.ListOptions) ([]container.Summary, error) {
				return []container.Summary{{ID: id}}, nil
			}

			u := &fakeUFW{}
			for _, from := range strings.Split(initial, ";") {
				u.rules = append(u.rules, Rule{
					Action: "allow", Proto: "tcp", From: from, To: "172.19.0.8", Port: "3306",
					Comment: name + ":" + id,
				})
			}
			originalRules := append([]Rule(nil), u.rules...)
			currentPolicy := initial
			renders, resolvers := 0, 0
			var output bytes.Buffer
			r := &Reconciler{
				Docker: source, Compose: true, Firewall: &Firewall{Run: u.run},
				LockFile: filepath.Join(t.TempDir(), "lock"), Output: &output,
				NewLabelResolver: func() LabelResolver {
					resolvers++
					return &ComposeLoader{run: func(context.Context, string, []string) ([]byte, []byte, error) {
						renders++
						if format == "YAML" {
							return []byte(fmt.Sprintf("services:\n  %s:\n    labels:\n      UFW_MANAGED: 'TRUE'\n      UFW_ALLOW_FROM: %q\n", service, currentPolicy)), nil, nil
						}
						result, err := json.Marshal(composeProject{Services: map[string]composeService{
							service: {Labels: map[string]string{"UFW_MANAGED": "TRUE", "UFW_ALLOW_FROM": currentPolicy}},
						}})
						return result, nil, err
					}}
				},
			}
			const noChanges = "Dry run: 0 command(s); no rules changed.\n"
			wantAdd := "DRY-RUN ADD ufw route allow proto tcp from " + newIP + " to 172.19.0.8 port 3306 comment 'ufw-docker-automated:" + id + " " + name + "'\nDry run: 1 command(s); no rules changed.\n"
			for _, step := range []struct {
				name   string
				policy string
				want   string
			}{
				{"unchanged policy retains legacy rules", initial, noChanges},
				{"published port suffix does not match target", initial + ";" + newIP + "-3312", noChanges},
				{"removing suffix adds new source", initial + ";" + newIP, wantAdd},
			} {
				currentPolicy = step.policy
				output.Reset()
				u.calls = nil
				if err := r.Reconcile(context.Background(), true); err != nil {
					t.Fatalf("%s: %v", step.name, err)
				}
				if got := output.String(); got != step.want {
					t.Fatalf("%s: output = %q; want %q", step.name, got, step.want)
				}
				if !reflect.DeepEqual(u.rules, originalRules) || !reflect.DeepEqual(u.calls, [][]string{{"show", "added"}}) {
					t.Fatalf("%s: dry run mutated the firewall: rules=%+v calls=%v", step.name, u.rules, u.calls)
				}
			}
			// Once a daemon pass applies the new policy, a later dry run should
			// be empty because the source is already present in the actual rules.
			if err := r.Reconcile(context.Background(), false); err != nil {
				t.Fatal(err)
			}
			if len(u.rules) != len(originalRules)+1 || !reflect.DeepEqual(u.rules[:len(originalRules)], originalRules) {
				t.Fatalf("applying the new source changed legacy rules: %+v", u.rules)
			}
			output.Reset()
			if err := r.Reconcile(context.Background(), true); err != nil {
				t.Fatal(err)
			}
			if output.String() != noChanges {
				t.Fatalf("already-applied source still has changes: %q", output.String())
			}
			if resolvers != 5 || renders != 5 {
				t.Fatalf("each pass must render fresh Compose policy: resolvers=%d renders=%d", resolvers, renders)
			}
			if c.Config.Labels["UFW_ALLOW_FROM"] != initial {
				t.Fatal("reconciliation mutated the inspected container's stored labels")
			}
		})
	}
}
