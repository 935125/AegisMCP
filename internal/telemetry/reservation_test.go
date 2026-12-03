package telemetry

import (
	"context"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

func TestReservationConcurrentReplayRestartAndTampering(t *testing.T) {
	path := filepath.Join(t.TempDir(), "audit.db")
	s, err := Open(path)
	if err != nil {
		t.Fatal(err)
	}
	r := Reservation{ExecutionID: "exec-fixture", ApprovalID: "approval-fixture", Principal: "developer", ContextID: "ctx", WorkspaceID: "workspace-default", Tool: "publish", Provider: "mock", Action: "create", Resource: "fixture", Origin: "mock://fixture", ArgsDigest: strings.Repeat("a", 64), PolicyVersion: 1, ExpiresAt: time.Now().Add(time.Hour)}
	var successes atomic.Int64
	var wg sync.WaitGroup
	for i := 0; i < 12; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			if s.ReserveExecution(context.Background(), r) == nil {
				successes.Add(1)
			}
		}()
	}
	wg.Wait()
	if successes.Load() != 1 {
		t.Fatalf("durable reservation accepted %d consumers", successes.Load())
	}
	if err := s.VerifyReservations(context.Background()); err != nil {
		t.Fatal(err)
	}
	s.Close()
	s, err = Open(path)
	if err != nil {
		t.Fatal(err)
	}
	r.ExecutionID = "another-execution"
	if s.ReserveExecution(context.Background(), r) == nil {
		t.Fatal("restart allowed same approval reservation")
	}
	var outcome string
	if err := s.db.QueryRow(`SELECT status FROM execution_intents WHERE intent_id='exec-fixture'`).Scan(&outcome); err != nil || outcome != "INDETERMINATE" {
		t.Fatal("interrupted execution was not conservatively reconciled")
	}
	if _, err := s.db.Exec(`UPDATE execution_reservations SET binding_json='{}'`); err != nil {
		t.Fatal(err)
	}
	s.Close()
	if reopened, err := Open(path); err == nil {
		reopened.Close()
		t.Fatal("corrupted reservation accepted after restart")
	}
}

func TestReservationRejectsTamperedApprovalUniquenessColumn(t *testing.T) {
	path := filepath.Join(t.TempDir(), "audit.db")
	s, err := Open(path)
	if err != nil {
		t.Fatal(err)
	}
	r := Reservation{ExecutionID: "exec-fixture", ApprovalID: "approval-fixture", Principal: "developer", ContextID: "ctx", WorkspaceID: "workspace-default", ArgsDigest: strings.Repeat("a", 64), PolicyVersion: 1, ExpiresAt: time.Now().Add(time.Hour)}
	if err := s.ReserveExecution(context.Background(), r); err != nil {
		t.Fatal(err)
	}
	if _, err := s.db.Exec(`UPDATE execution_reservations SET approval_id=NULL`); err != nil {
		t.Fatal(err)
	}
	s.Close()
	if reopened, err := Open(path); err == nil {
		reopened.Close()
		t.Fatal("tampered approval uniqueness accepted on restart")
	}
}
