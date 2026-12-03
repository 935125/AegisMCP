//go:build windows

package telemetry

import (
	"context"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
	"time"
)

func TestReservationSurvivesAbruptProcessExit(t *testing.T) {
	path := filepath.Join(t.TempDir(), "audit.db")
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	child := exec.CommandContext(ctx, os.Args[0], "-test.run=^TestReservationCrashChild$")
	child.Env = append(os.Environ(), "AEGIS_RESERVATION_CRASH_FIXTURE="+path)
	child.SysProcAttr = &syscall.SysProcAttr{HideWindow: true}
	err := child.Run()
	if exited, ok := err.(*exec.ExitError); !ok || exited.ExitCode() != 23 {
		t.Fatalf("crash fixture did not reach committed reservation: %v", err)
	}
	s, err := Open(path)
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	var status string
	if err := s.db.QueryRow(`SELECT status FROM execution_intents WHERE intent_id='crash-execution'`).Scan(&status); err != nil || status != "INDETERMINATE" {
		t.Fatal("crash outcome was not unknown")
	}
	r := crashReservation()
	r.ExecutionID = "retry-execution"
	if s.ReserveExecution(context.Background(), r) == nil {
		t.Fatal("crash allowed reuse of single-use approval")
	}
}

func crashReservation() Reservation {
	return Reservation{ExecutionID: "crash-execution", ApprovalID: "crash-approval", Principal: "developer", ContextID: "ctx", WorkspaceID: "workspace-default", Tool: "fixture", Provider: "mock", Action: "write", Resource: "fixture", Origin: "mock://fixture", ArgsDigest: strings.Repeat("c", 64), PolicyVersion: 1, ExpiresAt: time.Now().Add(time.Hour)}
}

func TestReservationCrashChild(t *testing.T) {
	path := os.Getenv("AEGIS_RESERVATION_CRASH_FIXTURE")
	if path == "" {
		return
	}
	s, err := Open(path)
	if err != nil {
		os.Exit(21)
	}
	if err := s.ReserveExecution(context.Background(), crashReservation()); err != nil {
		os.Exit(22)
	}
	// Deliberately bypass Close and every defer after the FULL-sync commit.
	os.Exit(23)
}
