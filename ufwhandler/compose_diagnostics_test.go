package ufwhandler

import (
	"context"
	"reflect"
	"strings"
	"testing"
)

func TestComposeLoaderDecodeDiagnostics(t *testing.T) {
	// Each marker represents configuration content that must never appear in an
	// error, even when a decoder would ordinarily report a field name or value.
	const privateKey = "private-configuration-key"
	const privateValue = "private-configuration-value"
	cases := []struct {
		name   string
		output string
		want   string
	}{
		{"empty output", "", "empty output"},
		{"whitespace output", " \t\r\n", "empty output"},
		{"truncated JSON", `{"private-configuration-key":"private-configuration-value",`, "invalid JSON at byte"},
		{"syntax error", `{"private-configuration-key":"private-configuration-value",!}`, "invalid JSON at byte"},
		{"trailing output", `{"services":{}} private-configuration-value`, "invalid JSON at byte"},
		{"top level string", `"private-configuration-value"`, "unexpected top-level JSON"},
		{"top level array", `["private-configuration-value"]`, "unexpected top-level JSON"},
		{"top level null", `null`, "unexpected top-level JSON"},
		{"services string", `{"services":"private-configuration-value"}`, "services must be a JSON object"},
		{"services array", `{"services":["private-configuration-value"]}`, "services must be a JSON object"},
		{"services null", `{"services":null}`, "services must be a JSON object"},
		{"service string", `{"services":{"private-configuration-key":"private-configuration-value"}}`, "a service must be a JSON object"},
		{"service array", `{"services":{"private-configuration-key":["private-configuration-value"]}}`, "a service must be a JSON object"},
		{"service null", `{"services":{"private-configuration-key":null}}`, "a service must be a JSON object"},
		{"labels string", `{"services":{"web":{"labels":"private-configuration-value"}}}`, "labels must be a JSON object"},
		{"labels array", `{"services":{"web":{"labels":["private-configuration-key=private-configuration-value"]}}}`, "labels must be a JSON object"},
		{"label number", `{"services":{"web":{"labels":{"private-configuration-key":824772319}}}}`, "label values must be JSON strings"},
		{"label boolean", `{"services":{"web":{"labels":{"private-configuration-key":true}}}}`, "label values must be JSON strings"},
		{"label array", `{"services":{"web":{"labels":{"private-configuration-key":["private-configuration-value"]}}}}`, "label values must be JSON strings"},
		{"label object", `{"services":{"web":{"labels":{"private-configuration-key":{"private-configuration-value":true}}}}}`, "label values must be JSON strings"},
		{"label null", `{"services":{"web":{"labels":{"private-configuration-key":null}}}}`, "label values must be JSON strings"},
		{"missing services", `{"private-configuration-key":"private-configuration-value"}`, "has no services"},
		// Decoding an earlier service successfully must not make its partial
		// policy usable when a later service has an unexpected representation.
		{"partial project", `{"services":{"web":{"labels":{"UFW_MANAGED":"FALSE"}},"private-configuration-key":{"labels":{"private-configuration-value":824772319}}}}`, "label values must be JSON strings"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			c := composeTestContainer(t)
			original := make(map[string]string, len(c.Config.Labels))
			for key, value := range c.Config.Labels {
				original[key] = value
			}
			calls := 0
			l := &ComposeLoader{run: func(context.Context, string, []string) ([]byte, []byte, error) {
				calls++
				if calls == 1 {
					return []byte(tc.output), []byte(privateValue), nil
				}
				return composeTestResult(map[string]string{"UFW_MANAGED": "TRUE", "UFW_ALLOW_FROM": "203.0.113.7-80"}), nil, nil
			}}
			labels, err := l.Labels(context.Background(), c)
			if err == nil || labels != nil {
				t.Fatalf("Labels = %v, %v; want error without partial policy", labels, err)
			}
			if !strings.Contains(err.Error(), tc.want) {
				t.Errorf("error = %q; want classification %q", err, tc.want)
			}
			for _, secret := range []string{privateKey, privateValue, "824772319"} {
				if strings.Contains(err.Error(), secret) {
					t.Errorf("diagnostic exposes configuration content %q: %v", secret, err)
				}
			}
			if len(l.projects) != 0 {
				t.Fatal("invalid output left a partially decoded project in the cache")
			}
			if !reflect.DeepEqual(c.Config.Labels, original) {
				t.Fatal("failed resolution changed inspected container labels")
			}
			// A retry after correcting the Compose output must run Compose again
			// and observe the corrected policy, rather than a partial cached value.
			labels, err = l.Labels(context.Background(), c)
			if err != nil || labels["UFW_ALLOW_FROM"] != "203.0.113.7-80" || calls != 2 {
				t.Fatalf("corrected retry = %v, %v after %d executions", labels, err, calls)
			}
		})
	}
}

func TestComposeLoaderNormalizedJSONCompatibility(t *testing.T) {
	for _, tc := range []struct {
		name       string
		output     string
		wantPolicy map[string]string
	}{
		{
			name:       "normalized label object with unrelated config",
			output:     `{"name":"project","services":{"web":{"image":"nginx:alpine","environment":{"APP_SECRET":"private-configuration-value"},"labels":{"UFW_MANAGED":"TRUE","UFW_ALLOW_FROM":"0.0.0.0/0-80","unrelated":"source-value"}}},"networks":{"default":{}}}`,
			wantPolicy: map[string]string{"UFW_MANAGED": "TRUE", "UFW_ALLOW_FROM": "0.0.0.0/0-80"},
		},
		{"labels omitted", `{"services":{"web":{"image":"nginx:alpine"}}}`, nil},
		{"labels null", `{"services":{"web":{"labels":null}}}`, nil},
		{"labels empty", `{"services":{"web":{"labels":{}}}}`, nil},
	} {
		t.Run(tc.name, func(t *testing.T) {
			c := composeTestContainer(t)
			l := &ComposeLoader{run: func(context.Context, string, []string) ([]byte, []byte, error) {
				return []byte(tc.output), nil, nil
			}}
			labels, err := l.Labels(context.Background(), c)
			if err != nil {
				t.Fatal(err)
			}
			for _, key := range composeUFWLabels {
				got, gotExists := labels[key]
				want, wantExists := tc.wantPolicy[key]
				if got != want || gotExists != wantExists {
					t.Errorf("%s = (%q, %t); want (%q, %t)", key, got, gotExists, want, wantExists)
				}
			}
			if labels["unrelated"] != "preserved" || labels[composeServiceLabel] != "web" {
				t.Fatal("Compose resolution replaced unrelated runtime labels or metadata")
			}
		})
	}
}
