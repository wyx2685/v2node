package task

import (
	"context"
	"strings"
	"testing"
	"time"
)

func TestExecuteWithTimeoutRecoversPanic(t *testing.T) {
	tk := &Task{
		Name:     "panic-task",
		Interval: time.Second,
		Execute: func(ctx context.Context) error {
			panic("simulated nil dereference")
		},
	}

	err := tk.ExecuteWithTimeout()
	if err == nil || !strings.Contains(err.Error(), "panicked") {
		t.Fatalf("expected recovered panic error, got %v", err)
	}
}

func TestExecuteWithTimeoutDoesNotTriggerReloadOnTimeout(t *testing.T) {
	reloadCh := make(chan struct{}, 1)
	tk := &Task{
		Name:     "timeout-task",
		Interval: 20 * time.Millisecond,
		ReloadCh: reloadCh,
		Execute: func(ctx context.Context) error {
			<-ctx.Done()
			time.Sleep(10 * time.Millisecond)
			return ctx.Err()
		},
	}

	if err := tk.ExecuteWithTimeout(); err != nil {
		t.Fatalf("expected nil error on timeout, got %v", err)
	}
	select {
	case <-reloadCh:
		t.Fatalf("timeout should not trigger ReloadCh")
	default:
	}

	// Also ensure nil ReloadCh never panics on timeout.
	tkNoReload := &Task{
		Name:     "timeout-task-no-reload",
		Interval: 20 * time.Millisecond,
		Execute: func(ctx context.Context) error {
			<-ctx.Done()
			return ctx.Err()
		},
	}
	if err := tkNoReload.ExecuteWithTimeout(); err != nil {
		t.Fatalf("expected nil error on timeout with nil ReloadCh, got %v", err)
	}
}
