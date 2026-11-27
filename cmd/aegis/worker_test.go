package main

import (
	"context"
	"os"
	"testing"

	"github.com/intern_ali/aegismcp/internal/proxy"
)

func newTestDemoWorker(ctx context.Context) (proxy.WorkerExecutor, func(), error) {
	executable, err := os.Executable()
	if err != nil {
		return nil, nil, err
	}
	worker, _, err := proxy.NewStdioExecutor(ctx, executable, []string{"-test.run=^TestSyntheticWorkerSubprocess$", "--", "synthetic-worker"})
	if err != nil {
		return nil, nil, err
	}
	return worker, func() { _ = worker.Close() }, nil
}

func TestSyntheticWorkerSubprocess(t *testing.T) {
	if len(os.Args) == 0 || os.Args[len(os.Args)-1] != "synthetic-worker" {
		return
	}
	if err := serveSyntheticWorker(context.Background(), os.Stdin, os.Stdout); err != nil {
		os.Exit(2)
	}
	os.Exit(0)
}
