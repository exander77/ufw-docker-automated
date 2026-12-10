package ufwhandler

import (
	"context"
	"errors"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/docker/docker/api/types/events"
)

type watchSession struct {
	ctx      context.Context
	options  events.ListOptions
	messages chan events.Message
	failures chan error
}

type fakeEventSource struct {
	sessions chan *watchSession
}

func (source *fakeEventSource) Events(ctx context.Context, options events.ListOptions) (<-chan events.Message, <-chan error) {
	session := &watchSession{
		ctx: ctx, options: options,
		messages: make(chan events.Message), failures: make(chan error),
	}
	source.sessions <- session
	return session.messages, session.failures
}

type watchHarness struct {
	source *fakeEventSource
	errors chan error
	done   chan struct{}
	cancel context.CancelFunc
}

func startWatch(t *testing.T, reconcile func(context.Context) error, interval time.Duration) *watchHarness {
	t.Helper()
	ctx, cancel := context.WithCancel(context.Background())
	harness := &watchHarness{
		source: &fakeEventSource{sessions: make(chan *watchSession, 10)},
		errors: make(chan error, 10), done: make(chan struct{}), cancel: cancel,
	}
	go func() {
		defer close(harness.done)
		if err := Watch(ctx, harness.source, reconcile, interval, func(err error) { harness.errors <- err }); err != nil {
			t.Errorf("Watch returned an error: %v", err)
		}
	}()
	t.Cleanup(func() {
		cancel()
		receiveWatch(t, harness.done)
	})
	return harness
}

func receiveWatch[T any](t *testing.T, ch <-chan T) T {
	t.Helper()
	select {
	case value := <-ch:
		return value
	case <-time.After(4 * time.Second):
		t.Fatal("timed out waiting for watcher")
		var zero T
		return zero
	}
}

func sendWatchEvent(t *testing.T, session *watchSession, typ events.Type, action events.Action) {
	t.Helper()
	select {
	case session.messages <- events.Message{Type: typ, Action: action}:
	case <-time.After(4 * time.Second):
		t.Fatal("watcher stopped consuming events")
	}
}

func TestWatchSubscribesBeforeInitialReconcile(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	source := &fakeEventSource{sessions: make(chan *watchSession, 1)}
	var session *watchSession
	err := Watch(ctx, source, func(context.Context) error {
		select {
		case session = <-source.sessions:
		default:
			t.Fatal("initial reconciliation ran before subscription")
		}
		cancel()
		return nil
	}, time.Hour, nil)
	if err != nil {
		t.Fatal(err)
	}
	if session == nil {
		t.Fatal("initial reconciliation did not run")
	}
	for _, typ := range []string{"container", "network"} {
		if !session.options.Filters.ExactMatch("type", typ) {
			t.Errorf("missing %s event filter", typ)
		}
	}
	if session.options.Filters.Contains("label") {
		t.Fatal("label filters can hide network events and changes to Compose management")
	}
	since, err := time.Parse(time.RFC3339Nano, session.options.Since)
	if err != nil || time.Since(since) < time.Second || time.Since(since) > 3*time.Second {
		t.Fatalf("subscription must replay the startup gap; since=%q err=%v", session.options.Since, err)
	}
	receiveWatch(t, session.ctx.Done())
}

func TestWatchQueuedEventsUseLatestStateAndSerializeReconciliation(t *testing.T) {
	var running atomic.Bool
	running.Store(true)
	var active, passes atomic.Int32
	var concurrent atomic.Bool
	started := make(chan int32, 10)
	snapshots := make(chan bool, 10)
	release := make(chan struct{})
	harness := startWatch(t, func(ctx context.Context) error {
		if active.Add(1) != 1 {
			concurrent.Store(true)
		}
		defer active.Add(-1)
		pass := passes.Add(1)
		started <- pass
		if pass == 2 {
			select {
			case <-release:
			case <-ctx.Done():
				return ctx.Err()
			}
		}
		snapshots <- running.Load()
		return nil
	}, time.Hour)
	session := receiveWatch(t, harness.source.sessions)
	receiveWatch(t, started)
	if !receiveWatch(t, snapshots) {
		t.Fatal("initial running container lost its rules")
	}

	running.Store(false)
	sendWatchEvent(t, session, events.ContainerEventType, events.ActionDie)
	if pass := receiveWatch(t, started); pass != 2 {
		t.Fatalf("expected second reconciliation; got %d", pass)
	}
	running.Store(true)
	sendWatchEvent(t, session, events.ContainerEventType, events.ActionStart)
	// Even a delayed death notification must use the running container's state.
	sendWatchEvent(t, session, events.ContainerEventType, events.ActionDie)
	// Consuming another message proves the pump has finished queuing the death
	// notification before the blocked reconciliation is released.
	sendWatchEvent(t, session, events.ContainerEventType, events.ActionResize)
	close(release)
	if !receiveWatch(t, snapshots) {
		t.Fatal("restarted container lost its rules")
	}
	if pass := receiveWatch(t, started); pass != 3 {
		t.Fatalf("events during a pass must queue another pass; got %d", pass)
	}
	if !receiveWatch(t, snapshots) {
		t.Fatal("delayed death event removed rules for a running container")
	}
	if concurrent.Load() {
		t.Fatal("reconciliation callbacks overlapped")
	}
	select {
	case pass := <-started:
		t.Fatalf("coalesced events unexpectedly triggered pass %d", pass)
	case <-time.After(30 * time.Millisecond):
	}
}

func TestWatchRepairsWithoutAnEvent(t *testing.T) {
	var rulePresent atomic.Bool
	repaired := make(chan struct{}, 10)
	harness := startWatch(t, func(context.Context) error {
		if !rulePresent.Swap(true) {
			repaired <- struct{}{}
		}
		return nil
	}, 10*time.Millisecond)
	receiveWatch(t, harness.source.sessions)
	receiveWatch(t, repaired)
	rulePresent.Store(false)
	receiveWatch(t, repaired)
	if !rulePresent.Load() {
		t.Fatal("periodic reconciliation did not repair the missing rule")
	}
}

func TestWatchRetriesReconciliationErrors(t *testing.T) {
	want := errors.New("Docker is temporarily unavailable")
	var passes atomic.Int32
	repaired := make(chan struct{}, 1)
	harness := startWatch(t, func(context.Context) error {
		if passes.Add(1) == 1 {
			return want
		}
		select {
		case repaired <- struct{}{}:
		default:
		}
		return nil
	}, 10*time.Millisecond)
	if err := receiveWatch(t, harness.errors); !errors.Is(err, want) {
		t.Fatalf("expected the reconciliation failure to be reported: %v", err)
	}
	receiveWatch(t, repaired)
}

func TestWatchReconnects(t *testing.T) {
	for _, failure := range []string{"message channel closed", "error channel closed", "Docker disconnected"} {
		t.Run(failure, func(t *testing.T) {
			t.Parallel()
			calls := make(chan struct{}, 10)
			harness := startWatch(t, func(context.Context) error {
				calls <- struct{}{}
				return nil
			}, time.Hour)
			first := receiveWatch(t, harness.source.sessions)
			receiveWatch(t, calls)
			switch failure {
			case "message channel closed":
				close(first.messages)
			case "error channel closed":
				close(first.failures)
			default:
				first.failures <- errors.New(failure)
			}
			if err := receiveWatch(t, harness.errors); err == nil || !strings.Contains(err.Error(), "Docker") {
				t.Fatalf("stream failure was not reported: %v", err)
			}
			receiveWatch(t, first.ctx.Done())
			second := receiveWatch(t, harness.source.sessions)
			receiveWatch(t, calls)
			sendWatchEvent(t, second, events.NetworkEventType, events.ActionConnect)
			receiveWatch(t, calls)
			harness.cancel()
			receiveWatch(t, harness.done)
			receiveWatch(t, second.ctx.Done())
		})
	}
}

func TestWatchBackoffIsCancellableAndDoesNotSpin(t *testing.T) {
	calls := make(chan struct{}, 10)
	harness := startWatch(t, func(context.Context) error {
		calls <- struct{}{}
		return nil
	}, time.Hour)
	session := receiveWatch(t, harness.source.sessions)
	receiveWatch(t, calls)
	close(session.messages)
	receiveWatch(t, harness.errors)
	select {
	case <-harness.source.sessions:
		t.Fatal("closed stream caused immediate reconnect without backoff")
	case <-calls:
		t.Fatal("closed stream caused repeated reconciliation")
	case <-time.After(30 * time.Millisecond):
	}
	harness.cancel()
	select {
	case <-harness.done:
	case <-time.After(500 * time.Millisecond):
		t.Fatal("cancellation waited for the reconnect backoff")
	}
}

func TestWatchCancellationReachesActiveReconciliation(t *testing.T) {
	started := make(chan struct{})
	harness := startWatch(t, func(ctx context.Context) error {
		close(started)
		<-ctx.Done()
		return ctx.Err()
	}, time.Hour)
	session := receiveWatch(t, harness.source.sessions)
	receiveWatch(t, started)
	harness.cancel()
	receiveWatch(t, harness.done)
	receiveWatch(t, session.ctx.Done())
	select {
	case err := <-harness.errors:
		t.Fatalf("normal cancellation must not report an error: %v", err)
	default:
	}
}

func TestWatchLifecycleAndNetworkChanges(t *testing.T) {
	calls := make(chan struct{}, 10)
	harness := startWatch(t, func(context.Context) error {
		calls <- struct{}{}
		return nil
	}, time.Hour)
	session := receiveWatch(t, harness.source.sessions)
	receiveWatch(t, calls)
	for typ, actions := range map[events.Type][]events.Action{
		events.ContainerEventType: {
			events.ActionCreate, events.ActionStart, events.ActionRestart, events.ActionStop,
			events.ActionDie, events.ActionDestroy, events.ActionKill, events.ActionOOM,
			events.ActionRename, events.ActionUpdate, events.ActionPause, events.ActionUnPause,
		},
		events.NetworkEventType: {
			events.ActionCreate, events.ActionDestroy, events.ActionConnect,
			events.ActionDisconnect, events.ActionUpdate,
		},
	} {
		for _, action := range actions {
			sendWatchEvent(t, session, typ, action)
			receiveWatch(t, calls)
		}
	}
	sendWatchEvent(t, session, events.ContainerEventType, events.ActionExecStart)
	sendWatchEvent(t, session, events.ImageEventType, events.ActionCreate)
	select {
	case <-calls:
		t.Fatal("irrelevant events triggered reconciliation")
	case <-time.After(30 * time.Millisecond):
	}
}

func TestWatchCancelledContextDoesNotSubscribe(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	source := &fakeEventSource{sessions: make(chan *watchSession, 1)}
	if err := Watch(ctx, source, func(context.Context) error {
		t.Fatal("reconciled an already canceled context")
		return nil
	}, time.Hour, nil); err != nil {
		t.Fatal(err)
	}
	select {
	case <-source.sessions:
		t.Fatal("subscribed with an already canceled context")
	default:
	}
}
