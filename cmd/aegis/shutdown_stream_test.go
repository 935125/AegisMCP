package main

import (
	"fmt"
	"net"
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

func TestDaemonStopsWithIncompleteHTTPHeaders(t *testing.T) {
	cfg, stop := serviceFixture(t)
	conn, err := net.Dial("tcp", fmt.Sprintf("127.0.0.1:%d", cfg.ManagementPort))
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	if _, err := conn.Write([]byte("GET /api/v1/health HTTP/1.1\r\nHost:")); err != nil {
		t.Fatal(err)
	}
	started := time.Now()
	stop()
	if time.Since(started) > 2*time.Second {
		t.Fatal("shutdown waited for a peer that never completed HTTP headers")
	}
}
