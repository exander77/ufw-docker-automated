package ufwhandler

import (
	"context"
	"encoding/json"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/docker/docker/api/types/container"
)

func composeTestContainer(t *testing.T) container.InspectResponse {
	t.Helper()
	dir := t.TempDir()
	file := filepath.Join(dir, "compose.yaml")
	if err := os.WriteFile(file, []byte("services: {}\n"), 0600); err != nil {
		t.Fatal(err)
	}
	return container.InspectResponse{Config: &container.Config{Labels: map[string]string{
		composeProjectLabel:     "project",
		composeServiceLabel:     "web",
		composeWorkingDirLabel:  dir,
		composeConfigFilesLabel: file,
		"UFW_MANAGED":           "TRUE",
		"UFW_ALLOW_FROM":        "192.0.2.0/24",
		"UFW_DENY_OUT":          "TRUE",
		"UFW_ALLOW_TO":          "198.51.100.1",
		"unrelated":             "preserved",
	}}}
}

func composeTestResult(labels map[string]string) []byte {
	output, err := json.Marshal(composeProject{Services: map[string]composeService{"web": {Labels: labels}}})
	if err != nil {
		panic(err)
	}
	return output
}

func TestComposeLoaderRuntimeLabels(t *testing.T) {
	original := map[string]string{"UFW_MANAGED": "TRUE", "UFW_ALLOW_FROM": "192.0.2.1"}
	l := &ComposeLoader{run: func(context.Context, string, []string) ([]byte, []byte, error) {
		t.Fatal("Compose should not run without Compose metadata")
		return nil, nil, nil
	}}
	labels, err := l.Labels(context.Background(), container.InspectResponse{Config: &container.Config{Labels: original}})
	if err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(labels, original) {
		t.Fatalf("labels = %v, want %v", labels, original)
	}
	labels["UFW_MANAGED"] = "FALSE"
	if original["UFW_MANAGED"] != "TRUE" {
		t.Fatal("returned labels alias the inspected labels")
	}
}

func TestComposeLoaderUsesCurrentPolicy(t *testing.T) {
	for _, tc := range []struct {
		name           string
		runtimeManaged string
		current        map[string]string
	}{
		{"newly enabled", "", map[string]string{"UFW_MANAGED": "TRUE", "UFW_ALLOW_FROM": "203.0.113.0/24", "unrelated": "source"}},
		{"removed labels", "TRUE", map[string]string{"UFW_MANAGED": "TRUE"}},
		{"management removed", "TRUE", nil},
		{"explicitly disabled", "TRUE", map[string]string{"UFW_MANAGED": "FALSE"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			c := composeTestContainer(t)
			c.Config.Labels["UFW_MANAGED"] = tc.runtimeManaged
			l := &ComposeLoader{run: func(context.Context, string, []string) ([]byte, []byte, error) {
				return composeTestResult(tc.current), nil, nil
			}}
			labels, err := l.Labels(context.Background(), c)
			if err != nil {
				t.Fatal(err)
			}
			for _, key := range composeUFWLabels {
				got, exists := labels[key]
				want, wantExists := tc.current[key]
				if got != want || exists != wantExists {
					t.Errorf("label %s = (%q, %t), want (%q, %t)", key, got, exists, want, wantExists)
				}
			}
			if labels["unrelated"] != "preserved" || labels[composeServiceLabel] != "web" {
				t.Fatal("runtime metadata and unrelated labels must remain unchanged")
			}
			if c.Config.Labels["UFW_ALLOW_FROM"] != "192.0.2.0/24" {
				t.Fatal("source resolution mutated the original inspect response")
			}
		})
	}
}

func TestComposeLoaderArgumentsAndCache(t *testing.T) {
	c := composeTestContainer(t)
	dir := c.Config.Labels[composeWorkingDirLabel]
	// Shell metacharacters and spaces are legal filenames and must stay inert.
	override := filepath.Join(dir, "override $(touch unwanted).yaml")
	env1 := filepath.Join(dir, "first env")
	env2 := filepath.Join(dir, "--second.env")
	for _, file := range []string{override, env1, env2} {
		if err := os.WriteFile(file, nil, 0600); err != nil {
			t.Fatal(err)
		}
	}
	first := c.Config.Labels[composeConfigFilesLabel]
	c.Config.Labels[composeConfigFilesLabel] = first + "," + override
	c.Config.Labels[composeEnvironmentFilesLabel] = env1 + "," + env2
	c.Config.Labels[composeProjectLabel] = "--hostile-project; echo secret"
	wantArgs := []string{"compose", "--ansi", "never", "--project-directory", dir, "--project-name", c.Config.Labels[composeProjectLabel], "--profile", "*", "--file", first, "--file", override, "--env-file", env1, "--env-file", env2, "config", "--format", "json"}
	calls := 0
	l := &ComposeLoader{run: func(ctx context.Context, workdir string, args []string) ([]byte, []byte, error) {
		calls++
		if workdir != dir || !reflect.DeepEqual(args, wantArgs) {
			t.Fatalf("command = %q in %q, want %q in %q", args, workdir, wantArgs, dir)
		}
		deadline, ok := ctx.Deadline()
		if !ok || time.Until(deadline) > composeTimeout || time.Until(deadline) <= 0 {
			t.Fatal("Compose command must have a bounded execution time")
		}
		return []byte(`{"services":{"web":{"labels":{"UFW_MANAGED":"TRUE"}},"worker":{"labels":{"UFW_MANAGED":"FALSE"}}}}`), nil, nil
	}}
	for _, service := range []string{"web", "worker", "web"} {
		c.Config.Labels[composeServiceLabel] = service
		labels, err := l.Labels(context.Background(), c)
		if err != nil {
			t.Fatal(err)
		}
		if service == "worker" && labels["UFW_MANAGED"] != "FALSE" {
			t.Fatal("cached project selected the wrong service")
		}
		labels["UFW_MANAGED"] = "mutated output"
	}
	if calls != 1 {
		t.Fatalf("rendered the same project %d times, want once", calls)
	}
	// A fresh loader must observe file edits in the next reconciliation.
	l = &ComposeLoader{run: func(context.Context, string, []string) ([]byte, []byte, error) {
		return composeTestResult(map[string]string{"UFW_MANAGED": "FALSE"}), nil, nil
	}}
	labels, err := l.Labels(context.Background(), c)
	if err != nil || labels["UFW_MANAGED"] != "FALSE" {
		t.Fatalf("new snapshot = %v, %v", labels, err)
	}
}

func TestComposeLoaderRejectsInvalidSources(t *testing.T) {
	cases := []struct {
		name   string
		change func(*container.InspectResponse)
	}{
		{"missing container config", func(c *container.InspectResponse) { c.Config = nil }},
		{"missing project", func(c *container.InspectResponse) { delete(c.Config.Labels, composeProjectLabel) }},
		{"missing service", func(c *container.InspectResponse) { delete(c.Config.Labels, composeServiceLabel) }},
		{"missing working dir", func(c *container.InspectResponse) { delete(c.Config.Labels, composeWorkingDirLabel) }},
		{"missing file metadata", func(c *container.InspectResponse) { delete(c.Config.Labels, composeConfigFilesLabel) }},
		{"relative working dir", func(c *container.InspectResponse) { c.Config.Labels[composeWorkingDirLabel] = "relative" }},
		{"absent working dir", func(c *container.InspectResponse) { c.Config.Labels[composeWorkingDirLabel] += "/missing" }},
		{"working dir is file", func(c *container.InspectResponse) {
			c.Config.Labels[composeWorkingDirLabel] = c.Config.Labels[composeConfigFilesLabel]
		}},
		{"relative file", func(c *container.InspectResponse) { c.Config.Labels[composeConfigFilesLabel] = "compose.yaml" }},
		{"stdin file", func(c *container.InspectResponse) { c.Config.Labels[composeConfigFilesLabel] = "-" }},
		{"remote file", func(c *container.InspectResponse) {
			c.Config.Labels[composeConfigFilesLabel] = "https://example.invalid/compose.yaml"
		}},
		{"missing file", func(c *container.InspectResponse) { c.Config.Labels[composeConfigFilesLabel] += ".missing" }},
		{"directory file", func(c *container.InspectResponse) {
			c.Config.Labels[composeConfigFilesLabel] = c.Config.Labels[composeWorkingDirLabel]
		}},
		{"partial file list", func(c *container.InspectResponse) { c.Config.Labels[composeConfigFilesLabel] += "," }},
		{"relative env file", func(c *container.InspectResponse) { c.Config.Labels[composeEnvironmentFilesLabel] = "local.env" }},
		{"absent env file", func(c *container.InspectResponse) {
			c.Config.Labels[composeEnvironmentFilesLabel] = filepath.Join(c.Config.Labels[composeWorkingDirLabel], "missing.env")
		}},
		{"empty env metadata", func(c *container.InspectResponse) { c.Config.Labels[composeEnvironmentFilesLabel] = "" }},
		{"only compose version metadata", func(c *container.InspectResponse) {
			c.Config.Labels = map[string]string{"com.docker.compose.version": "2.20.2"}
		}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			c := composeTestContainer(t)
			tc.change(&c)
			l := &ComposeLoader{run: func(context.Context, string, []string) ([]byte, []byte, error) {
				t.Fatal("invalid metadata must fail before executing Compose")
				return nil, nil, nil
			}}
			if labels, err := l.Labels(context.Background(), c); err == nil || labels != nil {
				t.Fatalf("Labels = %v, %v; want error with no partial policy", labels, err)
			}
		})
	}
}

func TestComposeLoaderRenderFailures(t *testing.T) {
	for _, tc := range []struct {
		name   string
		stdout string
		stderr string
		err    error
	}{
		{"command failure", "super-secret", "super-secret", errors.New("exit status 1")},
		{"malformed json", `{"super-secret":`, "", nil},
		{"invalid label type", `{"services":{"web":{"labels":{"UFW_ALLOW_FROM":42}}}}`, "", nil},
		{"missing services", `{}`, "", nil},
		{"missing service", `{"services":{"different":{}}}`, "", nil},
		{"missing interpolation", `{"services":{"web":{"labels":{"UFW_MANAGED":"TRUE","UFW_ALLOW_FROM":""}}}}`, `The "super-secret" variable is not set. Defaulting to a blank string.`, nil},
	} {
		t.Run(tc.name, func(t *testing.T) {
			c := composeTestContainer(t)
			l := &ComposeLoader{run: func(context.Context, string, []string) ([]byte, []byte, error) {
				return []byte(tc.stdout), []byte(tc.stderr), tc.err
			}}
			labels, err := l.Labels(context.Background(), c)
			if err == nil || labels != nil {
				t.Fatalf("Labels = %v, %v; want error with no partial policy", labels, err)
			}
			if strings.Contains(err.Error(), "super-secret") {
				t.Fatal("render failure exposed configuration contents")
			}
		})
	}
}

func TestComposeLoaderUnreadableSource(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Skip("root can read mode-000 files")
	}
	c := composeTestContainer(t)
	if err := os.Chmod(c.Config.Labels[composeConfigFilesLabel], 0); err != nil {
		t.Fatal(err)
	}
	l := &ComposeLoader{run: func(context.Context, string, []string) ([]byte, []byte, error) {
		t.Fatal("unreadable source must fail before executing Compose")
		return nil, nil, nil
	}}
	if labels, err := l.Labels(context.Background(), c); err == nil || labels != nil {
		t.Fatalf("Labels = %v, %v; want an error", labels, err)
	}
}

func TestComposeLoaderCancellation(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	var l ComposeLoader
	_, err := l.Labels(ctx, container.InspectResponse{Config: &container.Config{}})
	if !errors.Is(err, context.Canceled) {
		t.Fatalf("error = %v, want context.Canceled", err)
	}
}

func TestComposeOutputIsBounded(t *testing.T) {
	b := &composeOutputBuffer{limit: 4}
	for _, chunk := range []string{"ab", "cdef", "gh"} {
		if n, err := b.Write([]byte(chunk)); n != len(chunk) || err != nil {
			t.Fatalf("Write = %d, %v", n, err)
		}
	}
	if b.String() != "abcd" || !b.exceeded {
		t.Fatalf("buffer = %q, exceeded = %t", b.String(), b.exceeded)
	}
}

func TestComposeLoaderRealComposeMergeAndInterpolation(t *testing.T) {
	if _, err := exec.LookPath("docker"); err != nil {
		t.Skip("Docker Compose is not installed")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	if err := exec.CommandContext(ctx, "docker", "compose", "version").Run(); err != nil {
		t.Skip("Docker Compose plugin is not available")
	}
	c := composeTestContainer(t)
	dir := c.Config.Labels[composeWorkingDirLabel]
	base := c.Config.Labels[composeConfigFilesLabel]
	override := filepath.Join(dir, "override.yaml")
	for path, content := range map[string]string{
		base:                       "services:\n  web:\n    image: alpine\n    profiles: [optional]\n    labels:\n      - UFW_MANAGED=TRUE\n      - UFW_ALLOW_FROM=${UFW_COMPOSE_TEST_ADDRESS:?missing address}\n",
		override:                   "services:\n  web:\n    labels:\n      UFW_DENY_OUT: 'TRUE'\n      UFW_ALLOW_TO: 198.51.100.2\n",
		filepath.Join(dir, ".env"): "UFW_COMPOSE_TEST_ADDRESS=203.0.113.0/24\n",
	} {
		if err := os.WriteFile(path, []byte(content), 0600); err != nil {
			t.Fatal(err)
		}
	}
	c.Config.Labels[composeConfigFilesLabel] += "," + override
	var l ComposeLoader
	labels, err := l.Labels(ctx, c)
	if err != nil {
		t.Fatal(err)
	}
	for key, want := range map[string]string{"UFW_MANAGED": "TRUE", "UFW_ALLOW_FROM": "203.0.113.0/24", "UFW_DENY_OUT": "TRUE", "UFW_ALLOW_TO": "198.51.100.2"} {
		if labels[key] != want {
			t.Errorf("%s = %q, want %q", key, labels[key], want)
		}
	}
	// Explicit environment-file metadata takes precedence over .env, and later
	// files override earlier ones in the original command's order.
	firstEnv := filepath.Join(dir, "first.env")
	secondEnv := filepath.Join(dir, "second.env")
	if err := os.WriteFile(firstEnv, []byte("UFW_COMPOSE_TEST_ADDRESS=192.0.2.1\n"), 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(secondEnv, []byte("UFW_COMPOSE_TEST_ADDRESS=198.51.100.1\n"), 0600); err != nil {
		t.Fatal(err)
	}
	c.Config.Labels[composeEnvironmentFilesLabel] = firstEnv + "," + secondEnv
	labels, err = l.Labels(ctx, c)
	if err != nil || labels["UFW_ALLOW_FROM"] != "198.51.100.1" {
		t.Fatalf("explicit env files returned labels %v, error %v", labels, err)
	}
}
