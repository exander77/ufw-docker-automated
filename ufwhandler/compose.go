package ufwhandler

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"github.com/docker/docker/api/types/container"
)

const (
	composeProjectLabel          = "com.docker.compose.project"
	composeServiceLabel          = "com.docker.compose.service"
	composeWorkingDirLabel       = "com.docker.compose.project.working_dir"
	composeConfigFilesLabel      = "com.docker.compose.project.config_files"
	composeEnvironmentFilesLabel = "com.docker.compose.project.environment_file"
	composeTimeout               = 30 * time.Second
	composeOutputLimit           = 16 << 20
)

var composeUFWLabels = [...]string{"UFW_MANAGED", "UFW_ALLOW_FROM", "UFW_DENY_OUT", "UFW_ALLOW_TO"}

type composeService struct {
	Labels map[string]string `json:"labels"`
}

type composeProject struct {
	Services map[string]composeService `json:"services"`
}

// ComposeLoader reads current firewall labels from the Compose sources recorded
// on containers. Its zero value is ready to use. Create a new loader for each
// reconciliation: the project cache intentionally lasts only for that snapshot.
type ComposeLoader struct {
	mu       sync.Mutex
	projects map[string]composeProject
	run      func(context.Context, string, []string) ([]byte, []byte, error)
}

// Labels copies the inspected labels, replacing the four supported UFW labels
// with the current Compose service's policy. Containers without Compose metadata
// retain their inspected policy. Incomplete or unavailable sources are errors;
// callers must not apply a partially resolved firewall snapshot.
func (l *ComposeLoader) Labels(ctx context.Context, c container.InspectResponse) (map[string]string, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	if c.Config == nil {
		return nil, fmt.Errorf("cannot resolve firewall labels: container configuration is missing")
	}
	labels := make(map[string]string, len(c.Config.Labels))
	isCompose := false
	for key, value := range c.Config.Labels {
		labels[key] = value
		if strings.HasPrefix(key, "com.docker.compose.") {
			isCompose = true
		}
	}
	if !isCompose {
		return labels, nil
	}
	for _, key := range []string{composeProjectLabel, composeServiceLabel, composeWorkingDirLabel, composeConfigFilesLabel} {
		if strings.TrimSpace(labels[key]) == "" {
			return nil, fmt.Errorf("cannot resolve Compose firewall labels: metadata %q is missing", key)
		}
	}
	workdir := labels[composeWorkingDirLabel]
	if !filepath.IsAbs(workdir) {
		return nil, fmt.Errorf("Compose working directory must be an absolute local path")
	}
	info, err := os.Stat(workdir)
	if err != nil {
		return nil, fmt.Errorf("cannot access Compose working directory %q: %w", workdir, err)
	}
	if !info.IsDir() {
		return nil, fmt.Errorf("Compose working directory %q is not a directory", workdir)
	}
	files, err := composeLocalFiles(labels[composeConfigFilesLabel])
	if err != nil {
		return nil, fmt.Errorf("invalid Compose configuration files: %w", err)
	}
	var envFiles []string
	if value, present := labels[composeEnvironmentFilesLabel]; present {
		envFiles, err = composeLocalFiles(value)
		if err != nil {
			return nil, fmt.Errorf("invalid Compose environment files: %w", err)
		}
	}

	args := []string{"compose", "--ansi", "never", "--project-directory", workdir, "--project-name", labels[composeProjectLabel], "--profile", "*"}
	for _, file := range files {
		args = append(args, "--file", file)
	}
	for _, file := range envFiles {
		args = append(args, "--env-file", file)
	}
	args = append(args, "config", "--format", "json")
	// JSON encoding preserves argument boundaries even for hostile label values.
	keyBytes, _ := json.Marshal(args)
	key := string(keyBytes)

	l.mu.Lock()
	defer l.mu.Unlock()
	project, cached := l.projects[key]
	if !cached {
		run := l.run
		if run == nil {
			run = runComposeConfig
		}
		commandCtx, cancel := context.WithTimeout(ctx, composeTimeout)
		stdout, stderr, runErr := run(commandCtx, workdir, args)
		contextErr := commandCtx.Err()
		cancel()
		if contextErr != nil {
			return nil, fmt.Errorf("Compose config for project %q: %w", labels[composeProjectLabel], contextErr)
		}
		if runErr != nil {
			// Never include configuration output: it can contain application secrets.
			return nil, fmt.Errorf("Compose config failed for project %q: %w", labels[composeProjectLabel], runErr)
		}
		warning := strings.ToLower(string(stderr))
		if strings.Contains(warning, "variable is not set") || strings.Contains(warning, "defaulting to a blank string") {
			return nil, fmt.Errorf("Compose config for project %q has unresolved environment variables; restore its interpolation environment before reloading", labels[composeProjectLabel])
		}
		project, err = decodeComposeProject(stdout)
		if err != nil {
			return nil, fmt.Errorf("Compose config for project %q: %w; check `docker compose version` and its rendered config output format", labels[composeProjectLabel], err)
		}
		if l.projects == nil {
			l.projects = make(map[string]composeProject)
		}
		l.projects[key] = project
	}
	service, found := project.Services[labels[composeServiceLabel]]
	if !found {
		return nil, fmt.Errorf("Compose service %q is absent from project %q", labels[composeServiceLabel], labels[composeProjectLabel])
	}
	for _, key := range composeUFWLabels {
		delete(labels, key)
		if value, exists := service.Labels[key]; exists {
			labels[key] = value
		}
	}
	return labels, nil
}

// Compose v2.25.0 can emit rendered YAML despite config --format json. Accept
// that normalized output without rereading unresolved source YAML. Valid JSON,
// and malformed JSON containers, must still pass the strict JSON decoder.
func decodeComposeProject(output []byte) (composeProject, error) {
	trimmed := bytes.TrimSpace(output)
	if len(trimmed) == 0 || json.Valid(output) || trimmed[0] == '{' || trimmed[0] == '[' {
		return decodeComposeJSON(output)
	}
	project, yamlErr := decodeComposeYAML(output)
	if yamlErr == nil {
		return project, nil
	}
	_, jsonErr := decodeComposeJSON(output)
	return composeProject{}, fmt.Errorf("%v; rendered YAML fallback failed: %w", jsonErr, yamlErr)
}

// decodeComposeJSON distinguishes malformed JSON from unsupported Compose
// output shapes. Diagnostics must never include configuration values or arbitrary
// keys: unrelated environment variables and labels can contain application secrets.
func decodeComposeJSON(output []byte) (composeProject, error) {
	project := composeProject{}
	if len(bytes.TrimSpace(output)) == 0 {
		return project, fmt.Errorf("empty output; expected a JSON object")
	}
	var document map[string]json.RawMessage
	if err := json.Unmarshal(output, &document); err != nil {
		var syntaxErr *json.SyntaxError
		if errors.As(err, &syntaxErr) {
			return project, fmt.Errorf("invalid JSON at byte %d", syntaxErr.Offset)
		}
		return project, fmt.Errorf("unexpected top-level JSON %s; expected an object", composeJSONType(output))
	}
	if document == nil {
		return project, fmt.Errorf("unexpected top-level JSON null; expected an object")
	}
	rawServices, present := document["services"]
	if !present {
		return project, fmt.Errorf("has no services")
	}
	services, err := composeJSONObject(rawServices, "services")
	if err != nil {
		return project, err
	}
	project.Services = make(map[string]composeService, len(services))
	for name, rawService := range services {
		service, err := composeJSONObject(rawService, "a service")
		if err != nil {
			return composeProject{}, err
		}
		parsedService := composeService{}
		rawLabels, present := service["labels"]
		if present && composeJSONType(rawLabels) != "null" {
			labels, err := composeJSONObject(rawLabels, "labels")
			if err != nil {
				return composeProject{}, err
			}
			parsedService.Labels = make(map[string]string, len(labels))
			for key, rawValue := range labels {
				if kind := composeJSONType(rawValue); kind != "string" {
					field := "label values"
					for _, known := range composeUFWLabels {
						if key == known {
							field = known + " label values"
							break
						}
					}
					return composeProject{}, fmt.Errorf("%s must be JSON strings (got %s)", field, kind)
				}
				var value string
				// The complete document was already validated and the value is a string.
				if err := json.Unmarshal(rawValue, &value); err != nil {
					return composeProject{}, fmt.Errorf("could not decode a JSON string label value")
				}
				parsedService.Labels[key] = value
			}
		}
		project.Services[name] = parsedService
	}
	return project, nil
}

// composeJSONObject and composeJSONType only receive syntax-validated JSON.
func composeJSONObject(raw json.RawMessage, field string) (map[string]json.RawMessage, error) {
	if kind := composeJSONType(raw); kind != "object" {
		return nil, fmt.Errorf("%s must be a JSON object (got %s)", field, kind)
	}
	var object map[string]json.RawMessage
	if err := json.Unmarshal(raw, &object); err != nil {
		return nil, fmt.Errorf("could not decode %s JSON object", field)
	}
	return object, nil
}

func composeJSONType(raw []byte) string {
	switch bytes.TrimSpace(raw)[0] {
	case '{':
		return "object"
	case '[':
		return "array"
	case '"':
		return "string"
	case 't', 'f':
		return "boolean"
	case 'n':
		return "null"
	default:
		return "number"
	}
}

func composeLocalFiles(value string) ([]string, error) {
	files := strings.Split(value, ",")
	for i, value := range files {
		file := strings.TrimSpace(value)
		if !filepath.IsAbs(file) {
			return nil, fmt.Errorf("each path must be an absolute local filename")
		}
		info, err := os.Stat(file)
		if err != nil {
			return nil, fmt.Errorf("cannot access %q: %w", file, err)
		}
		if !info.Mode().IsRegular() {
			return nil, fmt.Errorf("%q is not a regular file", file)
		}
		opened, err := os.Open(file)
		if err != nil {
			return nil, fmt.Errorf("cannot read %q: %w", file, err)
		}
		if err := opened.Close(); err != nil {
			return nil, fmt.Errorf("cannot close %q: %w", file, err)
		}
		files[i] = file
	}
	return files, nil
}

func runComposeConfig(ctx context.Context, workdir string, args []string) ([]byte, []byte, error) {
	cmd := exec.CommandContext(ctx, "docker", args...)
	cmd.Dir = workdir
	// Environ derives PWD from Dir. Ignore caller-wide Compose source selection;
	// metadata and the project's own .env determine the sources for this project.
	for _, entry := range cmd.Environ() {
		key, _, _ := strings.Cut(entry, "=")
		if key != "COMPOSE_ENV_FILES" && key != "COMPOSE_DISABLE_ENV_FILE" {
			cmd.Env = append(cmd.Env, entry)
		}
	}
	stdout := &composeOutputBuffer{limit: composeOutputLimit}
	stderr := &composeOutputBuffer{limit: 1 << 20}
	cmd.Stdout = stdout
	cmd.Stderr = stderr
	// A killed command's descendants must not keep its output pipes open forever.
	cmd.WaitDelay = time.Second
	err := cmd.Run()
	if stdout.exceeded || stderr.exceeded {
		return nil, nil, fmt.Errorf("Compose config output exceeded its size limit")
	}
	return stdout.Bytes(), stderr.Bytes(), err
}

type composeOutputBuffer struct {
	buffer   bytes.Buffer
	limit    int
	exceeded bool
}

func (b *composeOutputBuffer) Bytes() []byte { return b.buffer.Bytes() }

func (b *composeOutputBuffer) String() string { return b.buffer.String() }

func (b *composeOutputBuffer) Write(p []byte) (int, error) {
	n := len(p)
	remaining := b.limit - b.buffer.Len()
	if n > remaining {
		b.exceeded = true
		p = p[:remaining]
	}
	_, _ = b.buffer.Write(p)
	return n, nil
}
