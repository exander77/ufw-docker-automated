package ufwhandler

import (
	"bytes"
	"context"
	"os"
	"os/exec"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
	"time"
)

// Compose v2.25.0 can emit this normalized YAML even when --format json is
// requested. Environment and networking fields are deliberately present: only
// service labels supply firewall policy, and other fields may contain secrets.
const normalizedComposeYAML = `name: project
services:
  web:
    environment:
      PRIVATE_DB_PASSWORD: private-configuration-value
    image: nginx:alpine
    labels:
      UFW_ALLOW_FROM: 0.0.0.0/0-80
      UFW_MANAGED: "TRUE"
      unrelated: source-value
    networks:
      default: null
    ports:
      - mode: ingress
        target: 80
        published: "8080"
        protocol: tcp
networks:
  default:
    name: project_default
`

func TestComposeLoaderAcceptsNormalizedYAML(t *testing.T) {
	c := composeTestContainer(t)
	calls := 0
	l := &ComposeLoader{run: func(context.Context, string, []string) ([]byte, []byte, error) {
		calls++
		return []byte(normalizedComposeYAML), nil, nil
	}}
	want := map[string]string{"UFW_MANAGED": "TRUE", "UFW_ALLOW_FROM": "0.0.0.0/0-80"}
	for range 2 {
		labels, err := l.Labels(context.Background(), c)
		if err != nil {
			t.Fatal(err)
		}
		for _, key := range composeUFWLabels {
			got, gotExists := labels[key]
			expected, wantExists := want[key]
			if got != expected || gotExists != wantExists {
				t.Errorf("%s = (%q, %t); want (%q, %t)", key, got, gotExists, expected, wantExists)
			}
		}
		if labels["unrelated"] != "preserved" {
			t.Fatal("unrelated container labels were replaced from Compose")
		}
		labels["UFW_MANAGED"] = "mutated result"
	}
	if calls != 1 {
		t.Fatalf("same project rendered %d times; want one per snapshot", calls)
	}
	// A fresh snapshot must reload YAML policy, just as it reloads JSON policy.
	l = &ComposeLoader{run: func(context.Context, string, []string) ([]byte, []byte, error) {
		return []byte(strings.Replace(normalizedComposeYAML, `UFW_MANAGED: "TRUE"`, `UFW_MANAGED: "FALSE"`, 1)), nil, nil
	}}
	labels, err := l.Labels(context.Background(), c)
	if err != nil || labels["UFW_MANAGED"] != "FALSE" {
		t.Fatalf("new YAML snapshot returned labels %v, error %v", labels, err)
	}
}

func TestComposeYAMLRejectsUnsafeOrIncompleteDocuments(t *testing.T) {
	for _, tc := range []struct {
		name   string
		output string
	}{
		{"empty", ""},
		{"whitespace", " \n\t"},
		{"top level scalar", "private-configuration-value\n"},
		{"top level list", "- private-configuration-value\n"},
		{"missing services", "private-configuration-key: private-configuration-value\n"},
		{"services null", "services: null\n"},
		{"services scalar", "services: private-configuration-value\n"},
		{"services list", "services:\n  - private-configuration-value\n"},
		{"service null", "services:\n  private-configuration-key: null\n"},
		{"service scalar", "services:\n  private-configuration-key: private-configuration-value\n"},
		{"service list", "services:\n  web: [private-configuration-value]\n"},
		{"service numeric key", "services:\n  824772319: {}\n"},
		{"labels scalar", "services:\n  web:\n    labels: private-configuration-value\n"},
		{"labels list", "services:\n  web:\n    labels:\n      - UFW_MANAGED=TRUE\n"},
		{"label null", "services:\n  web:\n    labels:\n      private-configuration-key: null\n"},
		{"label boolean", "services:\n  web:\n    labels:\n      UFW_MANAGED: true\n"},
		{"label numeric", "services:\n  web:\n    labels:\n      private-configuration-key: 824772319\n"},
		{"label numeric key", "services:\n  web:\n    labels:\n      824772319: private-configuration-value\n"},
		{"label object", "services:\n  web:\n    labels:\n      private-configuration-key: {private-configuration-value: true}\n"},
		{"label list", "services:\n  web:\n    labels:\n      private-configuration-key: [private-configuration-value]\n"},
		{"duplicate services key", "services: {}\nservices:\n  web: {}\n"},
		{"duplicate service key", "services:\n  web: {}\n  web:\n    labels: {}\n"},
		{"duplicate label key", "services:\n  web:\n    labels:\n      UFW_MANAGED: 'TRUE'\n      UFW_MANAGED: 'FALSE'\n"},
		{"duplicate unrelated key", "services:\n  web:\n    environment:\n      private-configuration-key: private-configuration-value\n      private-configuration-key: changed\n"},
		{"alias", "services:\n  web:\n    labels: &policy {UFW_MANAGED: 'TRUE'}\n  worker:\n    labels: *policy\n"},
		{"merge key", "services:\n  web:\n    labels:\n      <<: {UFW_MANAGED: 'TRUE'}\n"},
		{"multiple documents", normalizedComposeYAML + "---\nservices: {}\n"},
		{"trailing empty document", normalizedComposeYAML + "---\n"},
		{"truncated mapping", "services:\n  web:\n    labels: {private-configuration-key: private-configuration-value\n"},
		{"trailing parse failure", normalizedComposeYAML + "private-configuration-key: [private-configuration-value\n"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			project, err := decodeComposeYAML([]byte(tc.output))
			if err == nil {
				t.Fatalf("accepted unsafe or incomplete YAML: %#v", project)
			}
			for _, secret := range []string{"private-configuration-key", "private-configuration-value", "824772319"} {
				if strings.Contains(err.Error(), secret) {
					t.Errorf("YAML diagnostic exposes configuration content %q: %v", secret, err)
				}
			}
			// Exercise the actual loader as well, including its JSON/YAML
			// diagnostic wrapper and the project-cache boundary.
			c := composeTestContainer(t)
			calls := 0
			l := &ComposeLoader{run: func(context.Context, string, []string) ([]byte, []byte, error) {
				calls++
				if calls == 1 {
					return []byte(tc.output), nil, nil
				}
				return []byte(normalizedComposeYAML), nil, nil
			}}
			labels, err := l.Labels(context.Background(), c)
			if err == nil || labels != nil || len(l.projects) != 0 {
				t.Fatalf("failed YAML load = %v, %v; cached projects %d", labels, err, len(l.projects))
			}
			for _, secret := range []string{"private-configuration-key", "private-configuration-value", "824772319"} {
				if strings.Contains(err.Error(), secret) {
					t.Errorf("loader diagnostic exposes configuration content %q: %v", secret, err)
				}
			}
			labels, err = l.Labels(context.Background(), c)
			if err != nil || labels["UFW_ALLOW_FROM"] != "0.0.0.0/0-80" || calls != 2 {
				t.Fatalf("corrected YAML retry = %v, %v after %d executions", labels, err, calls)
			}
		})
	}
}

func TestComposeYAMLAllowsAbsentLabels(t *testing.T) {
	for _, output := range []string{
		"services:\n  web: {}\n",
		"services:\n  web:\n    labels: null\n",
		"services:\n  web:\n    labels: {}\n",
	} {
		project, err := decodeComposeYAML([]byte(output))
		if err != nil {
			t.Fatal(err)
		}
		service, exists := project.Services["web"]
		if !exists || len(service.Labels) != 0 {
			t.Fatalf("unexpected label-free service: %#v", project)
		}
	}
}

func TestReconcileYAMLComposeKeepsLegacyRule(t *testing.T) {
	c := snapshotFixture()
	c.Config = composeTestContainer(t).Config
	var output bytes.Buffer
	reads := 0
	r := &Reconciler{
		Docker:   sourceFor(c),
		Compose:  true,
		LockFile: filepath.Join(t.TempDir(), "reconcile.lock"),
		Output:   &output,
		NewLabelResolver: func() LabelResolver {
			return &ComposeLoader{run: func(context.Context, string, []string) ([]byte, []byte, error) {
				return []byte(normalizedComposeYAML), nil, nil
			}}
		},
		Firewall: &Firewall{Run: func(_ context.Context, args ...string) ([]byte, error) {
			if !reflect.DeepEqual(args, []string{"show", "added"}) {
				t.Fatalf("dry run attempted a firewall mutation: %q", args)
			}
			reads++
			return []byte(showAddedHeader + "ufw route allow proto tcp from any to 172.18.0.2 port 80 comment web:abcdef012345\n"), nil
		}},
	}
	if err := r.Reconcile(context.Background(), true); err != nil {
		t.Fatal(err)
	}
	if reads != 1 || output.String() != "Dry run: 0 command(s); no rules changed.\n" {
		t.Fatalf("YAML policy failed to preserve the matching legacy rule: reads=%d output=%q", reads, output.String())
	}
}

func TestComposeYAMLMatchesRealComposeRendering(t *testing.T) {
	if _, err := exec.LookPath("docker"); err != nil {
		t.Skip("Docker Compose is not installed")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	if err := exec.CommandContext(ctx, "docker", "compose", "version").Run(); err != nil {
		t.Skip("Docker Compose plugin is not available")
	}
	c := composeTestContainer(t)
	file := c.Config.Labels[composeConfigFilesLabel]
	config := "services:\n  web:\n    image: nginx:alpine\n    environment:\n      PRIVATE_DB_PASSWORD: private-configuration-value\n    labels:\n      - UFW_MANAGED=TRUE\n      - UFW_ALLOW_FROM=0.0.0.0/0-80\n    ports:\n      - '8080:80'\n"
	if err := os.WriteFile(file, []byte(config), 0600); err != nil {
		t.Fatal(err)
	}
	args := []string{"compose", "--project-name", "compose-yaml-test", "--file", file, "config", "--format", "yaml"}
	stdout, _, err := runComposeConfig(ctx, filepath.Dir(file), args)
	if err != nil {
		t.Fatalf("render actual Compose YAML: %v", err)
	}
	project, err := decodeComposeYAML(stdout)
	if err != nil {
		t.Fatalf("decode actual Compose YAML: %v", err)
	}
	want := map[string]string{"UFW_MANAGED": "TRUE", "UFW_ALLOW_FROM": "0.0.0.0/0-80"}
	if !reflect.DeepEqual(project.Services["web"].Labels, want) {
		t.Fatalf("rendered YAML policy = %v, want %v", project.Services["web"].Labels, want)
	}
}
