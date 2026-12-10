package ufwhandler

import (
	"context"
	"errors"
	"io"
	"path/filepath"
	"testing"
	"time"

	"github.com/docker/docker/api/types/container"
	"github.com/docker/docker/api/types/network"
	"github.com/docker/docker/errdefs"
	"github.com/docker/go-connections/nat"
)

type snapshotSource struct {
	list    func(context.Context, container.ListOptions) ([]container.Summary, error)
	inspect func(context.Context, string) (container.InspectResponse, error)
}

func (s snapshotSource) ContainerList(ctx context.Context, opts container.ListOptions) ([]container.Summary, error) {
	return s.list(ctx, opts)
}
func (s snapshotSource) ContainerInspect(ctx context.Context, id string) (container.InspectResponse, error) {
	return s.inspect(ctx, id)
}

type labelResolverFunc func(context.Context, container.InspectResponse) (map[string]string, error)

func (f labelResolverFunc) Labels(ctx context.Context, c container.InspectResponse) (map[string]string, error) {
	return f(ctx, c)
}

type firewallFunc func(context.Context, []Rule, bool, io.Writer) error

func (f firewallFunc) Reconcile(ctx context.Context, rules []Rule, dry bool, out io.Writer) error {
	return f(ctx, rules, dry, out)
}

func snapshotFixture() container.InspectResponse {
	return container.InspectResponse{
		ContainerJSONBase: &container.ContainerJSONBase{ID: "abcdef0123456789", Name: "/web", State: &container.State{Running: true}},
		Config:            &container.Config{Labels: map[string]string{"UFW_MANAGED": "TRUE"}},
		NetworkSettings: &container.NetworkSettings{
			NetworkSettingsBase: container.NetworkSettingsBase{Ports: nat.PortMap{"80/tcp": {{HostPort: "8080"}}}},
			Networks:            map[string]*network.EndpointSettings{"bridge": {IPAddress: "172.18.0.2"}},
		},
	}
}
func sourceFor(c container.InspectResponse) snapshotSource {
	return snapshotSource{
		list: func(_ context.Context, opts container.ListOptions) ([]container.Summary, error) {
			if opts.All || opts.Filters.Len() != 0 {
				return nil, errors.New("must list all running containers without label filtering")
			}
			return []container.Summary{{ID: "abcdef0123456789"}}, nil
		},
		inspect: func(context.Context, string) (container.InspectResponse, error) { return c, nil },
	}
}

func TestReconcileUsesFreshComposePolicyAndLiveAddresses(t *testing.T) {
	c := snapshotFixture()
	c.Config.Labels["UFW_MANAGED"] = "FALSE"
	passes := 0
	resolvers := 0
	r := &Reconciler{Docker: sourceFor(c), Compose: true, LockFile: filepath.Join(t.TempDir(), "lock")}
	r.NewLabelResolver = func() LabelResolver {
		resolvers++
		return labelResolverFunc(func(context.Context, container.InspectResponse) (map[string]string, error) {
			labels := map[string]string{"UFW_MANAGED": "TRUE", "UFW_ALLOW_FROM": "192.0.2.1-80-office"}
			if resolvers == 2 {
				labels["UFW_MANAGED"] = "FALSE"
			}
			return labels, nil
		})
	}
	r.Firewall = firewallFunc(func(_ context.Context, rules []Rule, dry bool, _ io.Writer) error {
		passes++
		if !dry {
			t.Error("dry-run flag was lost")
		}
		if passes == 1 && (len(rules) != 1 || rules[0].From != "192.0.2.1" || rules[0].To != "172.18.0.2" || rules[0].Port != "80") {
			t.Fatalf("unexpected rules: %+v", rules)
		}
		if passes == 2 && len(rules) != 0 {
			t.Fatalf("removed Compose management left rules: %+v", rules)
		}
		return nil
	})
	for i := 0; i < 2; i++ {
		if err := r.Reconcile(context.Background(), true); err != nil {
			t.Fatal(err)
		}
	}
	if passes != 2 || resolvers != 2 {
		t.Fatalf("passes=%d resolvers=%d", passes, resolvers)
	}
	if c.Config.Labels["UFW_MANAGED"] != "FALSE" {
		t.Fatal("modified original inspect config")
	}
}

func TestDiscoveryErrorsNeverReachFirewall(t *testing.T) {
	for _, failure := range []string{"list", "inspect", "incomplete", "compose", "invalid-label"} {
		t.Run(failure, func(t *testing.T) {
			c := snapshotFixture()
			if failure == "invalid-label" {
				c.Config.Labels["UFW_ALLOW_FROM"] = "not-an-address"
			}
			source := sourceFor(c)
			if failure == "list" {
				source.list = func(context.Context, container.ListOptions) ([]container.Summary, error) {
					return nil, errors.New("Docker unavailable")
				}
			}
			if failure == "inspect" {
				source.inspect = func(context.Context, string) (container.InspectResponse, error) {
					return container.InspectResponse{}, errors.New("transient inspect failure")
				}
			}
			if failure == "incomplete" {
				source.inspect = func(context.Context, string) (container.InspectResponse, error) {
					return container.InspectResponse{}, nil
				}
			}
			r := &Reconciler{Docker: source, LockFile: filepath.Join(t.TempDir(), "lock"), Compose: failure == "compose",
				NewLabelResolver: func() LabelResolver {
					return labelResolverFunc(func(context.Context, container.InspectResponse) (map[string]string, error) {
						return nil, errors.New("missing Compose source")
					})
				},
				Firewall: firewallFunc(func(context.Context, []Rule, bool, io.Writer) error {
					t.Error("firewall called on incomplete snapshot")
					return nil
				}),
			}
			if err := r.Reconcile(context.Background(), false); err == nil {
				t.Fatal("expected discovery failure")
			}
		})
	}
}

func TestStoppedAndRemovedContainersLeaveNoDesiredRules(t *testing.T) {
	for _, removed := range []bool{false, true} {
		c := snapshotFixture()
		c.State.Running = false
		source := sourceFor(c)
		if removed {
			source.inspect = func(context.Context, string) (container.InspectResponse, error) {
				return container.InspectResponse{}, errdefs.NotFound(errors.New("removed"))
			}
		}
		calls := 0
		r := &Reconciler{Docker: source, LockFile: filepath.Join(t.TempDir(), "lock"), Firewall: firewallFunc(func(_ context.Context, rules []Rule, _ bool, _ io.Writer) error {
			calls++
			if len(rules) != 0 {
				t.Fatalf("stopped rules: %+v", rules)
			}
			return nil
		})}
		if err := r.Reconcile(context.Background(), false); err != nil {
			t.Fatal(err)
		}
		if calls != 1 {
			t.Fatal("stale rules were not reconciled")
		}
	}
}

func TestReconciliationLockCoversDiscoveryAndIsCancellable(t *testing.T) {
	path := filepath.Join(t.TempDir(), "lock")
	unlock, err := acquireLock(context.Background(), path)
	if err != nil {
		t.Fatal(err)
	}
	defer unlock()
	source := sourceFor(snapshotFixture())
	source.list = func(context.Context, container.ListOptions) ([]container.Summary, error) {
		t.Error("discovery ran while another pass held lock")
		return nil, nil
	}
	r := &Reconciler{Docker: source, LockFile: path, Timeout: 20 * time.Millisecond, Firewall: firewallFunc(func(context.Context, []Rule, bool, io.Writer) error { t.Error("firewall ran without lock"); return nil })}
	if err := r.Reconcile(context.Background(), false); !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("want deadline, got %v", err)
	}
}

func TestFirewallFailureIsReturnedAndLockReleased(t *testing.T) {
	path := filepath.Join(t.TempDir(), "lock")
	want := errors.New("ufw failed")
	r := &Reconciler{Docker: sourceFor(snapshotFixture()), LockFile: path, Firewall: firewallFunc(func(context.Context, []Rule, bool, io.Writer) error { return want })}
	if err := r.Reconcile(context.Background(), false); !errors.Is(err, want) {
		t.Fatalf("firewall error: %v", err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), time.Second)
	defer cancel()
	unlock, err := acquireLock(ctx, path)
	if err != nil {
		t.Fatal(err)
	}
	unlock()
}
