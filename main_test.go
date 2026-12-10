package main

import (
	"bytes"
	"context"
	"flag"
	"io"
	"strings"
	"testing"
	"time"
)

func TestOptions(t *testing.T) {
	for _, tc := range []struct {
		args    []string
		command string
		dryRun  bool
		compose bool
	}{
		{nil, "run", false, true},
		{[]string{"reload"}, "reload", false, true},
		{[]string{"check"}, "check", false, true},
		{[]string{"reload", "--dry-run"}, "reload", true, true},
		{[]string{"--dry-run"}, "reload", true, true},
		{[]string{"run", "--compose=false"}, "run", false, false},
	} {
		t.Run(strings.Join(tc.args, " "), func(t *testing.T) {
			o, err := parseOptions(tc.args, io.Discard)
			if err != nil {
				t.Fatal(err)
			}
			if o.command != tc.command || o.dryRun != tc.dryRun || o.compose != tc.compose || o.interval != 30*time.Second {
				t.Fatalf("unexpected options: %+v", o)
			}
		})
	}
	for _, args := range [][]string{{"bad-command"}, {"reload", "extra"}, {"check", "--dry-run"}, {"--interval=0"}, {"--timeout=-1s"}, {"--lock-file="}, {"--unknown"}} {
		if _, err := parseOptions(args, io.Discard); err == nil {
			t.Errorf("accepted invalid options %v", args)
		}
	}
}

func TestHelpAndVersionDoNotConnect(t *testing.T) {
	t.Setenv("DOCKER_HOST", "invalid://must-not-connect")
	var out bytes.Buffer
	if err := run(context.Background(), []string{"--version"}, &out, io.Discard); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(out.String(), version) {
		t.Fatalf("version output: %q", out.String())
	}
	out.Reset()
	if err := run(context.Background(), []string{"--help"}, io.Discard, &out); err != flag.ErrHelp {
		t.Fatalf("help error: %v", err)
	}
	if !strings.Contains(out.String(), "reload --dry-run") {
		t.Fatalf("help output: %q", out.String())
	}
}
