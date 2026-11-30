package proxy

import (
	"context"
	"database/sql"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"

	_ "modernc.org/sqlite"
)

// FilesystemWorker implements a workspace-confined local filesystem MCP worker.
type FilesystemWorker struct {
	workspaceRoot string
}

// NewFilesystemWorker creates a worker confined to workspaceRoot.
func NewFilesystemWorker(workspaceRoot string) (*FilesystemWorker, error) {
	abs, err := filepath.Abs(workspaceRoot)
	if err != nil {
		return nil, fmt.Errorf("filesystem worker: invalid workspace path: %w", err)
	}
	if err := os.MkdirAll(abs, 0700); err != nil {
		return nil, fmt.Errorf("filesystem worker: mkdir failed: %w", err)
	}
	return &FilesystemWorker{workspaceRoot: abs}, nil
}

// Schemas returns the tool schemas advertised by the filesystem worker.
func (w *FilesystemWorker) Schemas() []MCPToolSchema {
	return []MCPToolSchema{
		{
			Name:        "read_file",
			Description: "Read contents of a file within the authorized workspace",
			InputSchema: json.RawMessage(`{"type":"object","properties":{"path":{"type":"string"}},"required":["path"]}`),
		},
		{
			Name:        "list_directory",
			Description: "List files within the authorized workspace",
			InputSchema: json.RawMessage(`{"type":"object","properties":{"path":{"type":"string"}}}`),
		},
	}
}

// Execute handles filesystem tool invocations with strict path boundary confinement.
func (w *FilesystemWorker) Execute(ctx context.Context, tool string, args json.RawMessage) ([]byte, error) {
	switch tool {
	case "read_file":
		var p struct {
			Path string `json:"path"`
		}
		if err := json.Unmarshal(args, &p); err != nil {
			return nil, fmt.Errorf("read_file: invalid arguments: %w", err)
		}
		targetPath := filepath.Join(w.workspaceRoot, filepath.Clean(p.Path))
		// Enforce workspace confinement boundary
		if !strings.HasPrefix(targetPath, w.workspaceRoot) {
			return nil, fmt.Errorf("PATH_TRAVERSAL_DENIED: path %q escapes workspace boundary", p.Path)
		}
		content, err := os.ReadFile(targetPath)
		if err != nil {
			return nil, fmt.Errorf("read_file: %w", err)
		}
		return json.Marshal(map[string]interface{}{
			"path":    p.Path,
			"content": string(content),
			"bytes":   len(content),
		})

	case "list_directory":
		var p struct {
			Path string `json:"path"`
		}
		_ = json.Unmarshal(args, &p)
		targetDir := filepath.Join(w.workspaceRoot, filepath.Clean(p.Path))
		if !strings.HasPrefix(targetDir, w.workspaceRoot) {
			return nil, fmt.Errorf("PATH_TRAVERSAL_DENIED: path %q escapes workspace boundary", p.Path)
		}
		entries, err := os.ReadDir(targetDir)
		if err != nil {
			return nil, fmt.Errorf("list_directory: %w", err)
		}
		var files []string
		for _, e := range entries {
			files = append(files, e.Name())
		}
		return json.Marshal(map[string]interface{}{
			"directory": p.Path,
			"entries":   files,
		})

	default:
		return nil, fmt.Errorf("unknown filesystem tool %q", tool)
	}
}

// SQLiteWorker implements a read-only SQLite database query MCP worker.
type SQLiteWorker struct {
	db *sql.DB
}

// NewSQLiteWorker creates a read-only SQLite worker backed by dbPath.
func NewSQLiteWorker(dbPath string) (*SQLiteWorker, error) {
	db, err := sql.Open("sqlite", dbPath)
	if err != nil {
		return nil, fmt.Errorf("sqlite worker: open failed: %w", err)
	}
	return &SQLiteWorker{db: db}, nil
}

// Close closes the underlying SQLite database.
func (w *SQLiteWorker) Close() error {
	if w.db != nil {
		return w.db.Close()
	}
	return nil
}

// Schemas returns the tool schemas advertised by the SQLite worker.
func (w *SQLiteWorker) Schemas() []MCPToolSchema {
	return []MCPToolSchema{
		{
			Name:        "query",
			Description: "Execute a strictly read-only SQL SELECT query against the database",
			InputSchema: json.RawMessage(`{"type":"object","properties":{"sql":{"type":"string"}},"required":["sql"]}`),
		},
	}
}

// Execute handles read-only SQL queries and fails closed on any mutation keyword.
func (w *SQLiteWorker) Execute(ctx context.Context, tool string, args json.RawMessage) ([]byte, error) {
	if tool != "query" {
		return nil, fmt.Errorf("unknown sqlite tool %q", tool)
	}
	var p struct {
		SQL string `json:"sql"`
	}
	if err := json.Unmarshal(args, &p); err != nil {
		return nil, fmt.Errorf("query: invalid arguments: %w", err)
	}

	cleanSQL := strings.TrimSpace(strings.ToUpper(p.SQL))
	if !strings.HasPrefix(cleanSQL, "SELECT") && !strings.HasPrefix(cleanSQL, "PRAGMA") && !strings.HasPrefix(cleanSQL, "EXPLAIN") {
		return nil, fmt.Errorf("MUTATION_DENIED: only read-only SELECT/PRAGMA/EXPLAIN queries permitted")
	}

	// Check forbidden mutation keywords
	for _, kw := range []string{"INSERT", "UPDATE", "DELETE", "DROP", "ALTER", "CREATE", "ATTACH", "DETACH", "REPLACE"} {
		if strings.Contains(cleanSQL, kw+" ") || strings.Contains(cleanSQL, kw+";") {
			return nil, fmt.Errorf("MUTATION_DENIED: forbidden keyword %q in read-only query", kw)
		}
	}

	rows, err := w.db.QueryContext(ctx, p.SQL)
	if err != nil {
		return nil, fmt.Errorf("query execution failed: %w", err)
	}
	defer rows.Close()

	cols, err := rows.Columns()
	if err != nil {
		return nil, err
	}

	var results []map[string]interface{}
	for rows.Next() {
		colVals := make([]interface{}, len(cols))
		colPointers := make([]interface{}, len(cols))
		for i := range colVals {
			colPointers[i] = &colVals[i]
		}
		if err := rows.Scan(colPointers...); err != nil {
			return nil, err
		}
		rowMap := make(map[string]interface{})
		for i, col := range cols {
			val := colVals[i]
			if b, ok := val.([]byte); ok {
				rowMap[col] = string(b)
			} else {
				rowMap[col] = val
			}
		}
		results = append(results, rowMap)
	}

	return json.Marshal(map[string]interface{}{
		"columns": cols,
		"rows":    results,
		"count":   len(results),
	})
}
