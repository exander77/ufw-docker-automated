package main

import (
	"context"
	"flag"
	"fmt"
	"io"
	"os"
	"os/signal"
	"syscall"
	"time"

	"github.com/docker/docker/client"
	"github.com/rs/zerolog/log"
	"github.com/shinebayar-g/ufw-docker-automated/logger"
	"github.com/shinebayar-g/ufw-docker-automated/ufwhandler"
)

var version = "dev"

type options struct {
	command  string
	dryRun   bool
	compose  bool
	interval time.Duration
	timeout  time.Duration
	lockFile string
	version  bool
}

func parseOptions(args []string, out io.Writer) (options, error) {
	o := options{command: "run"}
	if len(args) > 0 && (args[0] == "run" || args[0] == "reload" || args[0] == "check") {
		o.command, args = args[0], args[1:]
	}
	fs := flag.NewFlagSet("ufw-docker-automated", flag.ContinueOnError)
	fs.SetOutput(out)
	fs.BoolVar(&o.dryRun, "dry-run", false, "print a reload plan without changing firewall rules")
	fs.BoolVar(&o.compose, "compose", true, "read current UFW labels from Compose files identified by container metadata")
	fs.DurationVar(&o.interval, "interval", 30*time.Second, "daemon reconciliation interval")
	fs.DurationVar(&o.timeout, "timeout", 2*time.Minute, "timeout for one check or reconciliation, including waiting for its lock")
	fs.StringVar(&o.lockFile, "lock-file", ufwhandler.DefaultLockFile, "shared lock file for daemon and reload commands")
	fs.BoolVar(&o.version, "version", false, "print version and exit")
	fs.Usage = func() {
		fmt.Fprintln(out, "Usage: ufw-docker-automated [run|reload|check] [options]")
		fmt.Fprintln(out, "\nWith no command, watch Docker and periodically reconcile managed UFW rules.")
		fmt.Fprintln(out, "Use reload --dry-run to inspect changes; reload applies them once.")
		fmt.Fprintln(out, "Use check to inspect UFW/Docker forwarding prerequisites without changing them.")
		fs.PrintDefaults()
	}
	if err := fs.Parse(args); err != nil {
		return o, err
	}
	if fs.NArg() != 0 {
		return o, fmt.Errorf("unexpected argument %q; use run, reload, or check before options", fs.Arg(0))
	}
	if o.interval <= 0 || o.timeout <= 0 {
		return o, fmt.Errorf("interval and timeout must be positive")
	}
	if o.lockFile == "" {
		return o, fmt.Errorf("lock-file must not be empty")
	}
	if o.dryRun {
		if o.command == "check" {
			return o, fmt.Errorf("check is read-only; --dry-run applies to reload")
		}
		// --dry-run by itself is a useful, bounded preview too.
		o.command = "reload"
	}
	return o, nil
}

func run(ctx context.Context, args []string, out, errOut io.Writer) error {
	o, err := parseOptions(args, errOut)
	if err != nil {
		return err
	}
	if o.version {
		fmt.Fprintln(out, "ufw-docker-automated", version)
		return nil
	}
	if o.command == "check" {
		checkCtx, cancel := context.WithTimeout(ctx, o.timeout)
		defer cancel()
		return ufwhandler.CheckInstallation(checkCtx, out)
	}
	docker, err := client.NewClientWithOpts(client.FromEnv, client.WithAPIVersionNegotiation())
	if err != nil {
		return fmt.Errorf("create Docker client: %w", err)
	}
	defer docker.Close()
	reconciler := &ufwhandler.Reconciler{
		Docker: docker, Firewall: ufwhandler.NewFirewall(), Compose: o.compose,
		LockFile: o.lockFile, Timeout: o.timeout, Output: out,
	}
	if o.command == "reload" {
		return reconciler.Reconcile(ctx, o.dryRun)
	}
	log.Info().Dur("interval", o.interval).Msg("Watching Docker and reconciling UFW rules")
	return ufwhandler.Watch(ctx, docker, func(ctx context.Context) error {
		return reconciler.Reconcile(ctx, false)
	}, o.interval, func(err error) {
		log.Error().Err(err).Msg("Reconciliation will retry")
	})
}

func main() {
	logger.SetupLogger()
	ctx, cancel := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer cancel()
	if err := run(ctx, os.Args[1:], os.Stdout, os.Stderr); err != nil && err != flag.ErrHelp {
		fmt.Fprintln(os.Stderr, "ufw-docker-automated:", err)
		os.Exit(1)
	}
}
