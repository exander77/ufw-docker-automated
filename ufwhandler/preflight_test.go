package ufwhandler

import (
	"bytes"
	"context"
	"errors"
	"io"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"syscall"
	"testing"
	"time"
)

func installationStoredFixture(userChain string) string {
	return "# Docker firewall integration\n*filter\n:" + userChain + " - [0:0]\n" +
		":DOCKER-USER - [0:0]\n:custom-deny - [0:0]\n" +
		"-A DOCKER-USER -j " + userChain + "\n" +
		"-A DOCKER-USER -s 10.25.0.0/16 -j RETURN\n" +
		"-A DOCKER-USER -d 10.25.0.0/16 -p tcp --syn -j custom-deny\n" +
		"-A DOCKER-USER -j RETURN\n" +
		"-A custom-deny -m limit --limit 3/min -j LOG --log-prefix \"UFW # drop \"\n" +
		"-A custom-deny -j DROP\nCOMMIT\n"
}

func installationLiveFixture(userChain string) string {
	return "-P FORWARD DROP\n-N DOCKER-USER\n-N " + userChain + "\n-N custom-deny\n" +
		"-A FORWARD -j DOCKER-USER\n" +
		"-A DOCKER-USER -m comment --comment \"custom # hook\" -j " + userChain + "\n" +
		"-A DOCKER-USER -d 10.25.0.0/16 -p tcp --syn -j custom-deny\n" +
		"-A DOCKER-USER -j RETURN\n" +
		"-A custom-deny -m limit --limit 3/min -j LOG\n" +
		"-A custom-deny -j DROP\n"
}

func TestInstallationIPv6Config(t *testing.T) {
	for _, test := range []struct {
		name, config string
		want, fail   bool
	}{
		{"enabled", "IPV6=yes\n", true, false},
		{"disabled", "IPV6=no\n", false, false},
		{"quoted spaced", " #IPV6=no\n IPV6 = \"yes\" # enabled\n", true, false},
		{"single quoted", "IPV6='YES'", true, false},
		{"last assignment", "IPV6=yes\nIPV6=NO", false, false},
		{"export", "export IPV6='no'", false, false},
		{"comment only", "# IPV6=yes", false, true},
		{"missing", "DEFAULT_FORWARD_POLICY=DROP", false, true},
		{"invalid", "IPV6=maybe", false, true},
		{"shell expansion", "IPV6=$NETWORK_IPV6", false, true},
		{"shell command", "IPV6=$(touch /tmp/bad)", false, true},
		{"bad quote", "IPV6='yes", false, true},
		{"extra token", "IPV6=yes no", false, true},
		{"hash in value", "IPV6='yes#no'", false, true},
		{"empty", "IPV6= # disabled?", false, true},
	} {
		t.Run(test.name, func(t *testing.T) {
			got, err := installationIPv6(test.config)
			if (err != nil) != test.fail || (!test.fail && got != test.want) {
				t.Fatalf("installationIPv6() = %v, %v", got, err)
			}
		})
	}
}

func TestInstallationStoredRulesValidation(t *testing.T) {
	valid := installationStoredFixture("ufw-user-forward")
	for _, test := range []struct {
		name, data, failure string
	}{
		{"valid", valid, ""},
		{"ipv6", installationStoredFixture("ufw6-user-forward"), "missing ufw-user-forward chain"},
		{"empty", "", "no committed *filter"},
		{"wrong table", strings.ReplaceAll(valid, "*filter", "*nat"), "no committed *filter"},
		{"uncommitted", strings.ReplaceAll(valid, "COMMIT", ""), "missing COMMIT"},
		{"commented hook", strings.ReplaceAll(valid, "-A DOCKER-USER -j ufw-user-forward", "# -A DOCKER-USER -j ufw-user-forward"), "before the required unconditional jump"},
		{"conditional hook", strings.ReplaceAll(valid, "-j ufw-user-forward", "-s 10.0.0.0/8 -j ufw-user-forward"), "before the required unconditional jump"},
		{"hook after return", strings.ReplaceAll(valid, "-A DOCKER-USER -j ufw-user-forward", "-A DOCKER-USER -j RETURN\n-A DOCKER-USER -j ufw-user-forward"), "reaches RETURN before"},
		{"hook after accept", strings.ReplaceAll(valid, "-A DOCKER-USER -j ufw-user-forward", "-A DOCKER-USER -j ACCEPT\n-A DOCKER-USER -j ufw-user-forward"), "reaches ACCEPT before"},
		{"hook after deny target", strings.ReplaceAll(valid, "-A DOCKER-USER -j ufw-user-forward", "-A DOCKER-USER -j custom-deny\n-A DOCKER-USER -j ufw-user-forward"), "reaches custom-deny before"},
		{"missing user declaration", strings.ReplaceAll(valid, ":ufw-user-forward - [0:0]\n", ""), "missing ufw-user-forward chain"},
		{"missing docker declaration", strings.ReplaceAll(valid, ":DOCKER-USER - [0:0]\n", ""), "not declared"},
		{"missing deny", strings.ReplaceAll(valid, "-A custom-deny -j DROP", ""), "no verifiable deny path"},
		{"deny chain return", strings.ReplaceAll(valid, "-A custom-deny -j DROP", "-A custom-deny -j RETURN\n-A custom-deny -j DROP"), "no verifiable deny path"},
		{"deny after return", strings.ReplaceAll(valid, "-A DOCKER-USER -d", "-A DOCKER-USER -j RETURN\n-A DOCKER-USER -d"), "no verifiable deny path"},
		{"later uncommitted block", valid + "*filter\n:DOCKER-USER - [0:0]\n", "missing COMMIT"},
		{"later overrides hook", valid + "*filter\n:DOCKER-USER - [0:0]\nCOMMIT\n", "DOCKER-USER has no unconditional jump"},
		{"later overrides deny chain", valid + "*filter\n:custom-deny - [0:0]\n-A custom-deny -j RETURN\nCOMMIT\n", "no verifiable deny path"},
		{"later unrelated chain", valid + "*filter\n:unrelated - [0:0]\n-A unrelated -j RETURN\nCOMMIT\n", ""},
		{"rule outside table", valid + "-A DOCKER-USER -j ufw-user-forward\n", "outside a table"},
		{"insert unsupported", strings.ReplaceAll(valid, "-A DOCKER-USER", "-I DOCKER-USER"), "unsupported filter directive"},
		{"goto hook", strings.ReplaceAll(valid, "-j ufw-user-forward", "-g ufw-user-forward"), "before the required unconditional jump"},
		{"malformed jump", strings.ReplaceAll(valid, "-j ufw-user-forward", "-j"), "invalid jump"},
	} {
		t.Run(test.name, func(t *testing.T) {
			table, err := parseInstallationRules(test.data)
			if err == nil {
				err = table.checkDockerUser("ufw-user-forward")
			}
			if test.failure == "" {
				if err != nil {
					t.Fatal(err)
				}
			} else if err == nil || !strings.Contains(err.Error(), test.failure) {
				t.Fatalf("got %v; want %q", err, test.failure)
			}
		})
	}
}

func TestInstallationActiveHooksAndDeny(t *testing.T) {
	valid := installationLiveFixture("ufw-user-forward")
	for _, test := range []struct {
		name, data, failure string
	}{
		{"valid", valid, ""},
		{"no docker forward hook", strings.ReplaceAll(valid, "-A FORWARD -j DOCKER-USER\n", ""), "FORWARD has no unconditional jump"},
		{"bypass accept", strings.ReplaceAll(valid, "-A FORWARD -j DOCKER-USER", "-A FORWARD -j ACCEPT\n-A FORWARD -j DOCKER-USER"), "FORWARD reaches ACCEPT before"},
		{"docker forwarding first", strings.ReplaceAll(valid, "-A FORWARD -j DOCKER-USER", "-A FORWARD -j DOCKER-FORWARD\n-A FORWARD -j DOCKER-USER"), "FORWARD reaches DOCKER-FORWARD before"},
		{"deny missing live", strings.ReplaceAll(valid, "-A custom-deny -j DROP", ""), "no verifiable deny path"},
		{"direct deny", strings.ReplaceAll(valid, "-A DOCKER-USER -d 10.25.0.0/16 -p tcp --syn -j custom-deny", "-A DOCKER-USER -j DROP"), ""},
		{"reject", strings.ReplaceAll(valid, "-j DROP", "-j REJECT"), ""},
		{"empty", "", "missing FORWARD chain"},
		{"non rule output", "Warning: unavailable", "unsupported filter directive"},
	} {
		t.Run(test.name, func(t *testing.T) {
			table, err := parseInstallationSnapshot(test.data)
			if err == nil {
				err = table.checkActive("ufw-user-forward")
			}
			if test.failure == "" {
				if err != nil {
					t.Fatal(err)
				}
			} else if err == nil || !strings.Contains(err.Error(), test.failure) {
				t.Fatalf("got %v; want %q", err, test.failure)
			}
		})
	}
}

type installationFixture struct {
	files    map[string]string
	fileErrs map[string]error
	outputs  map[string]string
	cmdErrs  map[string]error
	reads    []string
	commands [][]string
}

func newInstallationFixture() *installationFixture {
	return &installationFixture{
		files: map[string]string{
			"/etc/default/ufw":      "IPV6=yes\n",
			"/etc/ufw/after.rules":  installationStoredFixture("ufw-user-forward"),
			"/etc/ufw/after6.rules": installationStoredFixture("ufw6-user-forward"),
		},
		fileErrs: map[string]error{},
		outputs: map[string]string{
			"ufw":       "Status: active\n",
			"iptables":  installationLiveFixture("ufw-user-forward"),
			"ip6tables": installationLiveFixture("ufw6-user-forward"),
		},
		cmdErrs: map[string]error{},
	}
}

func (f *installationFixture) checker() installationChecker {
	return installationChecker{
		readFile: func(path string) ([]byte, error) {
			f.reads = append(f.reads, path)
			if err := f.fileErrs[path]; err != nil {
				return nil, err
			}
			data, exists := f.files[path]
			if !exists {
				return nil, os.ErrNotExist
			}
			return []byte(data), nil
		},
		run: func(ctx context.Context, name string, args ...string) ([]byte, error) {
			f.commands = append(f.commands, append([]string{name}, args...))
			if _, ok := ctx.Deadline(); !ok {
				return nil, errors.New("missing command timeout")
			}
			return []byte(f.outputs[name]), f.cmdErrs[name]
		},
	}
}

func TestInstallationCheckAggregatesFailuresAndDoesNotMutate(t *testing.T) {
	for _, test := range []struct {
		name, failure string
		modify        func(*installationFixture)
	}{
		{"valid", "", func(f *installationFixture) {}},
		{"missing file", "/etc/ufw/after.rules", func(f *installationFixture) { delete(f.files, "/etc/ufw/after.rules") }},
		{"unreadable file", "permission denied", func(f *installationFixture) { f.fileErrs["/etc/ufw/after.rules"] = os.ErrPermission }},
		{"inactive UFW", "UFW is inactive", func(f *installationFixture) { f.outputs["ufw"] = "Status: inactive\n" }},
		{"unknown UFW status", "cannot be verified", func(f *installationFixture) { f.outputs["ufw"] = "" }},
		{"missing ufw tool", "executable unavailable", func(f *installationFixture) { f.cmdErrs["ufw"] = errors.New("executable unavailable") }},
		{"missing iptables tool", "executable unavailable", func(f *installationFixture) { f.cmdErrs["iptables"] = errors.New("executable unavailable") }},
		{"missing IPv6 file", "/etc/ufw/after6.rules", func(f *installationFixture) { delete(f.files, "/etc/ufw/after6.rules") }},
		{"missing IPv6 Docker hooks", "ip6tables active", func(f *installationFixture) { f.outputs["ip6tables"] = "-P FORWARD DROP\n" }},
		{"missing defaults", "/etc/default/ufw", func(f *installationFixture) { delete(f.files, "/etc/default/ufw") }},
		{"multiple failures", "UFW status", func(f *installationFixture) {
			delete(f.files, "/etc/ufw/after.rules")
			f.outputs["ufw"] = "Status: inactive\n"
		}},
	} {
		t.Run(test.name, func(t *testing.T) {
			f := newInstallationFixture()
			test.modify(f)
			var output bytes.Buffer
			err := f.checker().check(context.Background(), &output)
			if test.failure == "" {
				if err != nil || !strings.Contains(output.String(), "Required UFW/Docker hooks and deny paths found") {
					t.Fatalf("check = %v\n%s", err, &output)
				}
			} else if err == nil || !strings.Contains(err.Error(), test.failure) || !strings.Contains(output.String(), "FAIL ") || strings.Contains(output.String(), "Required UFW/Docker hooks and deny paths found") {
				t.Fatalf("check = %v; want failure %q\n%s", err, test.failure, &output)
			}
			for _, cmd := range f.commands {
				wantArgs := []string{"-w", "5", "-t", "filter", "-S"}
				if cmd[0] == "ufw" {
					wantArgs = []string{"status"}
				} else if cmd[0] != "iptables" && cmd[0] != "ip6tables" {
					t.Fatalf("unexpected command %v", cmd)
				}
				if !reflect.DeepEqual(cmd[1:], wantArgs) {
					t.Fatalf("unexpected or mutating argv: %v", cmd)
				}
			}
			if test.name == "multiple failures" && (!strings.Contains(output.String(), "FAIL /etc/ufw/after.rules") || !strings.Contains(output.String(), "FAIL UFW status")) {
				t.Fatal("failures were not aggregated")
			}
		})
	}
}

func TestInstallationCheckSkipsIPv6OnlyWhenConfigured(t *testing.T) {
	f := newInstallationFixture()
	f.files["/etc/default/ufw"] = "IPV6=no\n"
	delete(f.files, "/etc/ufw/after6.rules")
	var output bytes.Buffer
	if err := f.checker().check(context.Background(), &output); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(output.String(), "IPv6 checks skipped because IPV6=no") {
		t.Fatal("missing skip diagnostic")
	}
	for _, path := range f.reads {
		if strings.Contains(path, "after6") {
			t.Fatal("read disabled IPv6 rules")
		}
	}
	for _, cmd := range f.commands {
		if cmd[0] == "ip6tables" {
			t.Fatal("queried disabled IPv6 rules")
		}
	}
}

func TestInstallationCommandTimeoutAndCancellation(t *testing.T) {
	f := newInstallationFixture()
	f.files["/etc/default/ufw"] = "IPV6=no\n"
	c := f.checker()
	c.timeout = time.Millisecond
	c.run = func(ctx context.Context, _ string, _ ...string) ([]byte, error) {
		<-ctx.Done()
		return nil, ctx.Err()
	}
	if err := c.check(context.Background(), io.Discard); !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("missing timeout: %v", err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if err := c.check(ctx, nil); !errors.Is(err, context.Canceled) {
		t.Fatalf("missing cancellation: %v", err)
	}
}

func TestReadInstallationFile(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "after.rules")
	if err := os.WriteFile(path, []byte("*filter\nCOMMIT\n"), 0600); err != nil {
		t.Fatal(err)
	}
	if data, err := readInstallationFile(path); err != nil || string(data) != "*filter\nCOMMIT\n" {
		t.Fatalf("read = %q, %v", data, err)
	}
	if _, err := readInstallationFile(dir); err == nil || !strings.Contains(err.Error(), "not a regular file") {
		t.Fatalf("directory accepted: %v", err)
	}
	if _, err := readInstallationFile(filepath.Join(dir, "missing")); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("missing file accepted: %v", err)
	}
	fifo := filepath.Join(dir, "fifo")
	if err := syscall.Mkfifo(fifo, 0600); err != nil {
		t.Fatal(err)
	}
	if _, err := readInstallationFile(fifo); err == nil || !strings.Contains(err.Error(), "not a regular file") {
		t.Fatalf("FIFO accepted: %v", err)
	}
}
