package ufwhandler

import (
	"context"
	"errors"
	"fmt"
	"time"

	"github.com/docker/docker/api/types/events"
	"github.com/docker/docker/api/types/filters"
)

// Watch reconciles the current Docker state at startup, after lifecycle events,
// and periodically. Events request a fresh snapshot; an old die or stop event
// can therefore never directly remove the rules of a restarted container.
// Reconciliation runs serially, and events arriving during a pass queue another
// pass. Docker outages and reconciliation errors are reported and retried until
// ctx is canceled, at which point Watch returns nil.
func Watch(ctx context.Context, source EventSource, reconcile func(context.Context) error, interval time.Duration, report func(error)) error {
	if source == nil || reconcile == nil {
		return errors.New("Docker event source and reconciliation callback are required")
	}
	if ctx.Err() != nil {
		return nil
	}
	if interval <= 0 {
		interval = 30 * time.Second
	}
	watchCtx, cancel := context.WithCancel(ctx)
	defer cancel()
	changes := make(chan struct{}, 1)
	streamErrors := make(chan error, 1)
	done := make(chan struct{})

	// Subscribe before the first snapshot. Docker's subscription is asynchronous;
	// a short replay window also covers events while its HTTP stream is opening.
	streamCtx, cancelStream := context.WithCancel(watchCtx)
	messages, failures := source.Events(streamCtx, watchEventOptions())
	go pumpEvents(watchCtx, source, messages, failures, cancelStream, changes, streamErrors, done)
	defer func() {
		cancel()
		<-done
	}()

	ticker := time.NewTicker(interval)
	defer ticker.Stop()
	requestReconcile(changes)
	for {
		select {
		case <-watchCtx.Done():
			return nil
		case err := <-streamErrors:
			if report != nil && watchCtx.Err() == nil {
				report(err)
			}
			continue
		case <-changes:
		case <-ticker.C:
		}
		if watchCtx.Err() != nil {
			return nil
		}
		if err := reconcile(watchCtx); err != nil && watchCtx.Err() == nil && report != nil {
			report(fmt.Errorf("reconcile Docker firewall rules: %w", err))
		}
	}
}

func watchEventOptions() events.ListOptions {
	return events.ListOptions{
		Since: time.Now().Add(-time.Second).Format(time.RFC3339Nano),
		Filters: filters.NewArgs(
			filters.Arg("type", string(events.ContainerEventType)),
			filters.Arg("type", string(events.NetworkEventType)),
		),
	}
}

func requestReconcile(changes chan<- struct{}) {
	select {
	case changes <- struct{}{}:
	default:
	}
}

func changesDockerRules(message events.Message) bool {
	switch message.Type {
	case events.ContainerEventType:
		switch message.Action {
		case events.ActionCreate, events.ActionStart, events.ActionRestart,
			events.ActionStop, events.ActionDie, events.ActionDestroy,
			events.ActionKill, events.ActionOOM, events.ActionRename,
			events.ActionUpdate, events.ActionPause, events.ActionUnPause:
			return true
		}
	case events.NetworkEventType:
		switch message.Action {
		case events.ActionCreate, events.ActionDestroy, events.ActionConnect,
			events.ActionDisconnect, events.ActionUpdate:
			return true
		}
	}
	return false
}

func pumpEvents(ctx context.Context, source EventSource, messages <-chan events.Message, failures <-chan error,
	cancelStream context.CancelFunc, changes chan<- struct{}, streamErrors chan<- error, done chan<- struct{}) {
	defer close(done)
	defer func() { cancelStream() }()
	const minimumBackoff = time.Second
	const maximumBackoff = 30 * time.Second
	backoff := minimumBackoff

	for {
		var failure error
	stream:
		for {
			select {
			case <-ctx.Done():
				cancelStream()
				return
			case message, ok := <-messages:
				if !ok {
					failure = errors.New("Docker event stream closed")
					break stream
				}
				backoff = minimumBackoff
				if changesDockerRules(message) {
					requestReconcile(changes)
				}
			case err, ok := <-failures:
				if !ok {
					failure = errors.New("Docker event error stream closed")
					break stream
				}
				if err != nil {
					failure = fmt.Errorf("Docker event stream: %w", err)
					break stream
				}
			}
		}
		cancelStream()
		select {
		case streamErrors <- failure:
		case <-ctx.Done():
			return
		}
		timer := time.NewTimer(backoff)
		select {
		case <-ctx.Done():
			timer.Stop()
			return
		case <-timer.C:
		}
		if backoff < maximumBackoff {
			backoff *= 2
			if backoff > maximumBackoff {
				backoff = maximumBackoff
			}
		}
		var streamCtx context.Context
		streamCtx, cancelStream = context.WithCancel(ctx)
		messages, failures = source.Events(streamCtx, watchEventOptions())
		// Reconnect repairs changes made while Docker was unreachable, even when
		// the daemon no longer has the corresponding events in its history.
		requestReconcile(changes)
	}
}
