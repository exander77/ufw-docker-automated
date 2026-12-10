package ufwhandler

import (
	"context"
	"fmt"
	"io"
	"os"
	"sort"
	"syscall"
	"time"

	"github.com/docker/docker/api/types/container"
	"github.com/docker/docker/errdefs"
)

const DefaultLockFile = "/run/lock/ufw-docker-automated.lock"

type ContainerSource interface {
	ContainerList(context.Context, container.ListOptions) ([]container.Summary, error)
	ContainerInspect(context.Context, string) (container.InspectResponse, error)
}

type LabelResolver interface {
	Labels(context.Context, container.InspectResponse) (map[string]string, error)
}

type RuleReconciler interface {
	Reconcile(context.Context, []Rule, bool, io.Writer) error
}

// Reconciler uses Docker and UFW as the source of truth. A lock covers discovery
// as well as application, so a separate reload cannot apply an older snapshot
// after the daemon has already repaired the same containers.
type Reconciler struct {
	Docker           ContainerSource
	Firewall         RuleReconciler
	Compose          bool
	NewLabelResolver func() LabelResolver
	LockFile         string
	Timeout          time.Duration
	Output           io.Writer
}

func (r *Reconciler) Reconcile(ctx context.Context, dryRun bool) error {
	if r.Docker == nil || r.Firewall == nil {
		return fmt.Errorf("Docker and firewall clients are required")
	}
	timeout := r.Timeout
	if timeout <= 0 {
		timeout = 2 * time.Minute
	}
	ctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	lockPath := r.LockFile
	if lockPath == "" {
		lockPath = DefaultLockFile
	}
	unlock, err := acquireLock(ctx, lockPath)
	if err != nil {
		return err
	}
	defer unlock()

	var resolver LabelResolver
	if r.Compose {
		if r.NewLabelResolver != nil {
			resolver = r.NewLabelResolver()
		} else {
			resolver = &ComposeLoader{}
		}
		if resolver == nil {
			return fmt.Errorf("Compose label resolver is required")
		}
	}
	snapshot, err := runningContainers(ctx, r.Docker, resolver)
	if err != nil {
		return err
	}
	desired, err := DesiredRules(snapshot)
	if err != nil {
		return fmt.Errorf("validate desired firewall rules: %w", err)
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	output := r.Output
	if output == nil {
		output = io.Discard
	}
	return r.Firewall.Reconcile(ctx, desired, dryRun, output)
}

func runningContainers(ctx context.Context, source ContainerSource, resolver LabelResolver) ([]container.InspectResponse, error) {
	// Do not filter UFW_MANAGED here: current Compose files may newly enable
	// management even when the labels on an existing container say otherwise.
	listed, err := source.ContainerList(ctx, container.ListOptions{})
	if err != nil {
		return nil, fmt.Errorf("list running Docker containers: %w", err)
	}
	sort.Slice(listed, func(i, j int) bool { return listed[i].ID < listed[j].ID })
	var snapshot []container.InspectResponse
	seen := make(map[string]bool)
	for _, summary := range listed {
		if summary.ID == "" {
			return nil, fmt.Errorf("Docker returned a container with no ID")
		}
		if seen[summary.ID] {
			continue
		}
		seen[summary.ID] = true
		inspected, err := source.ContainerInspect(ctx, summary.ID)
		if errdefs.IsNotFound(err) {
			// Removal between list and inspect is an ordinary lifecycle event.
			continue
		}
		if err != nil {
			return nil, fmt.Errorf("inspect container %s: %w", summary.ID, err)
		}
		if inspected.ContainerJSONBase == nil || inspected.State == nil || inspected.Config == nil {
			return nil, fmt.Errorf("incomplete Docker inspection for container %s", summary.ID)
		}
		if !inspected.State.Running || inspected.State.Restarting {
			continue
		}
		if resolver != nil {
			labels, err := resolver.Labels(ctx, inspected)
			if err != nil {
				return nil, fmt.Errorf("resolve Compose policy for container %s: %w", summary.ID, err)
			}
			// Do not mutate Config objects saved by an in-memory client.
			config := *inspected.Config
			config.Labels = labels
			inspected.Config = &config
		}
		snapshot = append(snapshot, inspected)
	}
	return snapshot, nil
}

func acquireLock(ctx context.Context, path string) (func(), error) {
	// /run/lock can be writable by other users. Do not follow a symlink placed
	// there, and do not truncate an existing lock file.
	fd, err := syscall.Open(path, syscall.O_CREAT|syscall.O_RDWR|syscall.O_CLOEXEC|syscall.O_NOFOLLOW, 0600)
	if err != nil {
		return nil, fmt.Errorf("open reconciliation lock %s: %w", path, err)
	}
	file := os.NewFile(uintptr(fd), path)
	for {
		if err := ctx.Err(); err != nil {
			file.Close()
			return nil, fmt.Errorf("wait for reconciliation lock: %w", err)
		}
		err = syscall.Flock(fd, syscall.LOCK_EX|syscall.LOCK_NB)
		if err == nil {
			return func() { file.Close() }, nil
		}
		if err != syscall.EWOULDBLOCK && err != syscall.EAGAIN {
			file.Close()
			return nil, fmt.Errorf("lock reconciliation: %w", err)
		}
		timer := time.NewTimer(50 * time.Millisecond)
		select {
		case <-ctx.Done():
			timer.Stop()
		case <-timer.C:
		}
	}
}
