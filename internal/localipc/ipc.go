// Package localipc transports stdio MCP streams to one persistent local runtime.
// Agent transport tokens are deliberately distinct from administrative tokens.
// This is authentication between roles, not isolation from a malicious same-user process.
package localipc

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"github.com/intern_ali/aegismcp/internal/config"
	"github.com/intern_ali/aegismcp/internal/identity"
)

// Token loads or atomically creates a role-specific bearer token. Never log its value.
func Token(dir, role string) (string, error) {
	if !validTokenRole(role) {
		return "", fmt.Errorf("localipc: invalid token role")
	}
	if err := EnsurePrivateDir(dir); err != nil {
		return "", err
	}
	path := filepath.Join(dir, role+".token")
	f, err := openPrivateToken(path, false)
	if err == nil {
		return readToken(f)
	}
	if !os.IsNotExist(err) {
		return "", err
	}
	raw := make([]byte, 32)
	if _, err := rand.Read(raw); err != nil {
		return "", err
	}
	value := hex.EncodeToString(raw)
	f, err = openPrivateToken(path, true)
	if os.IsExist(err) {
		return Token(dir, role)
	}
	if err != nil {
		return "", err
	}
	if _, err := f.WriteString(value); err != nil {
		f.Close()
		return "", err
	}
	if err := f.Sync(); err != nil {
		f.Close()
		return "", err
	}
	if err := f.Close(); err != nil {
		return "", err
	}
	return value, nil
}

func validTokenRole(role string) bool {
	return role == "mgmt" || role == "mgmt-read" || role == "agent"
}

// CheckPrivateDir validates existing state without changing its permissions.
func CheckPrivateDir(dir string) error { return checkPrivateDir(dir) }

// OpenPrivateFile verifies the opened file's ownership/access before reading.
// It never creates a file, repairs its ACL or interprets its contents.
func OpenPrivateFile(path string) (*os.File, error) { return openPrivateToken(path, false) }

// ReadToken never creates credentials or repairs an unsafe existing file.
func ReadToken(dir, role string) (string, error) {
	if !validTokenRole(role) {
		return "", fmt.Errorf("localipc: invalid token role")
	}
	if err := checkPrivateDir(dir); err != nil {
		return "", err
	}
	f, err := openPrivateToken(filepath.Join(dir, role+".token"), false)
	if err != nil {
		return "", err
	}
	return readToken(f)
}

func readToken(f *os.File) (string, error) {
	defer f.Close()
	data, err := io.ReadAll(io.LimitReader(f, 66))
	if err != nil {
		return "", err
	}
	value := strings.TrimSpace(string(data))
	decoded, err := hex.DecodeString(value)
	if err != nil || len(decoded) != 32 || len(data) > 65 {
		return "", fmt.Errorf("localipc: invalid token file")
	}
	return value, nil
}

type StreamHandler func(context.Context, io.Reader, io.Writer, *identity.AuthorizationContext) error

// Handler serves bounded concurrent connections to shared state. Tool execution is
// serialized across streams to prevent a parallel raw read racing a public write.
type Handler struct {
	Token    string
	Context  *identity.AuthorizationContext
	Serve    StreamHandler
	Mode     config.ExecutionMode
	slots    chan struct{}
	nonceMu  sync.Mutex
	nonces   map[string]int64
	instance string
}

func New(token string, ac *identity.AuthorizationContext, serve StreamHandler) *Handler {
	h := &Handler{Token: token, Context: ac, Serve: serve, slots: make(chan struct{}, 8), nonces: make(map[string]int64)}
	if ac != nil {
		h.Mode = ac.ActiveMode
	}
	raw := make([]byte, 32)
	if _, err := rand.Read(raw); err == nil {
		h.instance = hex.EncodeToString(raw)
	}
	return h
}

func (h *Handler) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	if (r.Method != http.MethodPost && r.Method != http.MethodHead) || r.Header.Get("Origin") != "" || r.URL.Path != "/internal/mcp" {
		http.Error(w, "invalid local transport request", http.StatusForbidden)
		return
	}
	if !h.authenticate(r) {
		http.Error(w, "unauthorized", http.StatusUnauthorized)
		return
	}
	if !validMode(h.Mode) || h.Context == nil || h.Serve == nil {
		http.Error(w, "runtime unavailable", http.StatusServiceUnavailable)
		return
	}
	if config.ExecutionMode(r.Header.Get(modeHeader)) != h.Mode {
		http.Error(w, "execution mode mismatch", http.StatusConflict)
		return
	}
	w.Header().Set(modeHeader, string(h.Mode))
	w.Header().Set(instanceHeader, h.instance)
	w.Header().Set(proofHeader, responseProof(h.Token, r, h.Mode, http.StatusOK, h.instance))
	w.Header().Set("Cache-Control", "no-store")
	if r.Method == http.MethodHead {
		w.WriteHeader(http.StatusOK)
		return
	}
	if r.Header.Get("Content-Type") != "application/x-ndjson" {
		http.Error(w, "NDJSON required", http.StatusUnsupportedMediaType)
		return
	}
	select {
	case h.slots <- struct{}{}:
		defer func() { <-h.slots }()
	default:
		http.Error(w, "connection limit", http.StatusServiceUnavailable)
		return
	}
	if err := http.NewResponseController(w).EnableFullDuplex(); err != nil {
		http.Error(w, "duplex unavailable", http.StatusServiceUnavailable)
		return
	}
	// The bridge will not read stdin until it verifies this interim proof on
	// the actual streaming connection. A port rebind after HEAD cannot obtain
	// MCP arguments simply by accepting the subsequent POST connection.
	w.Header().Set(proofHeader, responseProof(h.Token, r, h.Mode, http.StatusContinue, h.instance))
	w.WriteHeader(http.StatusContinue)
	w.Header().Set(proofHeader, responseProof(h.Token, r, h.Mode, http.StatusOK, h.instance))
	if r.Context().Err() != nil {
		return
	}
	w.Header().Set("Content-Type", "application/x-ndjson")
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(http.StatusOK)
	http.NewResponseController(w).Flush()
	// BaseContext cancellation must also wake a stream blocked on network I/O.
	// Checking ctx only between MCP frames cannot interrupt an idle body read.
	controller := http.NewResponseController(w)
	stopCancellation := context.AfterFunc(r.Context(), func() {
		_ = controller.SetReadDeadline(time.Now())
		_ = controller.SetWriteDeadline(time.Now())
		_ = r.Body.Close()
	})
	defer stopCancellation()
	_ = h.Serve(r.Context(), r.Body, flushWriter{w}, h.Context)
}

type flushWriter struct{ http.ResponseWriter }

func (f flushWriter) Write(p []byte) (int, error) {
	n, err := f.ResponseWriter.Write(p)
	if err == nil {
		err = http.NewResponseController(f.ResponseWriter).Flush()
	}
	return n, err
}

// Bridge never starts a second runtime or reads management authentication material.
func Bridge(ctx context.Context, baseURL, token string, input io.Reader, output io.Writer) error {
	return BridgeWithMode(ctx, baseURL, token, config.ModeBroker, input, output)
}
