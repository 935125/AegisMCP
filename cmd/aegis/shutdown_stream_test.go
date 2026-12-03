package main

import (
	"testing"
	"time"
)

func TestDaemonStopsWithIdleMCPStream(t *testing.T) {
	cfg, stop := serviceFixture(t)
	client := connect(t, cfg)
	defer client.close(t)
	started := time.Now()
	stop()
	if time.Since(started) > 2*time.Second {
		t.Fatal("shutdown waited on an idle authenticated MCP request body")
	}
}
