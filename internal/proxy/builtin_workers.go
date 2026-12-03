package proxy

import (
	"context"
	"database/sql"
	"encoding/json"
	"fmt"
	"io"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"time"

	"modernc.org/sqlite"
	sqlite3 "modernc.org/sqlite/lib"
)

// FilesystemWorker implements a workspace-confined local filesystem MCP worker.
type FilesystemWorker struct {
	workspaceRoot string
	root          *os.Root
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
	root, err := os.OpenRoot(abs)
	if err != nil {
		return nil, fmt.Errorf("filesystem worker: workspace unavailable")
	}
	return &FilesystemWorker{workspaceRoot: abs, root: root}, nil
}

func (w *FilesystemWorker) Close() error { return w.root.Close() }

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
		file, err := w.root.Open(p.Path)
		if err != nil {
			return nil, fmt.Errorf("PATH_TRAVERSAL_DENIED: file unavailable within workspace")
		}
		defer file.Close()
		content, err := io.ReadAll(io.LimitReader(file, (1<<20)+1))
		if err != nil {
			return nil, fmt.Errorf("read_file: %w", err)
		}
		if len(content) > 1<<20 {
			return nil, fmt.Errorf("filesystem worker: file exceeds output limit")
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
		if json.Unmarshal(args, &p) != nil {
			return nil, fmt.Errorf("list_directory: invalid arguments")
		}
		if p.Path == "" {
			p.Path = "."
		}
		dir, err := w.root.Open(p.Path)
		if err != nil {
			return nil, fmt.Errorf("PATH_TRAVERSAL_DENIED: directory unavailable within workspace")
		}
		defer dir.Close()
		files, err := dir.Readdirnames(1001)
		if err == io.EOF {
			err = nil
		}
		if err != nil {
			return nil, fmt.Errorf("list_directory: %w", err)
		}
		if len(files) > 1000 {
			return nil, fmt.Errorf("filesystem worker: directory exceeds output limit")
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
	abs, err := filepath.Abs(dbPath)
	if err != nil {
		return nil, fmt.Errorf("sqlite worker: invalid database path")
	}
	path := filepath.ToSlash(abs)
	if !strings.HasPrefix(path, "/") {
		path = "/" + path
	}
	dsn := &url.URL{Scheme: "file", Path: path}
	query := url.Values{"mode": {"ro"}, "_pragma": {"query_only(1)"}}
	dsn.RawQuery = query.Encode()
	db, err := sql.Open("sqlite", dsn.String())
	if err != nil {
		return nil, fmt.Errorf("sqlite worker: open failed: %w", err)
	}
	db.SetMaxOpenConns(4)
	if err := db.Ping(); err != nil {
		db.Close()
		return nil, fmt.Errorf("sqlite worker: read-only database unavailable")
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
	ctx, cancel := context.WithTimeout(ctx, 15*time.Second)
	defer cancel()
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
	// The supported query surface is one bounded SELECT/EXPLAIN statement.
	// Reject separators even inside literals rather than implementing a partial
	// SQL parser; this prevents a SELECT prefix from hiding VACUUM INTO or PRAGMA.
	if len(p.SQL) > 64<<10 || strings.Contains(p.SQL, ";") {
		return nil, fmt.Errorf("MUTATION_DENIED: statement separators or oversized query")
	}
	if !strings.HasPrefix(cleanSQL, "SELECT") && !strings.HasPrefix(cleanSQL, "EXPLAIN") {
		return nil, fmt.Errorf("MUTATION_DENIED: only read-only SELECT/EXPLAIN queries permitted")
	}

	// Check forbidden mutation keywords
	for _, kw := range []string{"INSERT", "UPDATE", "DELETE", "DROP", "ALTER", "CREATE", "ATTACH", "DETACH", "REPLACE"} {
		if strings.Contains(cleanSQL, kw+" ") || strings.Contains(cleanSQL, kw+";") {
			return nil, fmt.Errorf("MUTATION_DENIED: forbidden keyword %q in read-only query", kw)
		}
	}

	// Bound values in the engine before rows.Next allocates their Go copies.
	// Limits belong to a specific connection, so apply them to the connection
	// used for this query, including any newly opened replacement connection.
	conn, err := w.db.Conn(ctx)
	if err != nil {
		return nil, fmt.Errorf("sqlite worker: connection unavailable")
	}
	defer conn.Close()
	for _, limit := range []struct{ id, value int }{
		{sqlite3.SQLITE_LIMIT_LENGTH, 1 << 20},
		{sqlite3.SQLITE_LIMIT_SQL_LENGTH, 64 << 10},
		{sqlite3.SQLITE_LIMIT_COLUMN, 128},
		{sqlite3.SQLITE_LIMIT_EXPR_DEPTH, 64},
		{sqlite3.SQLITE_LIMIT_COMPOUND_SELECT, 32},
		{sqlite3.SQLITE_LIMIT_ATTACHED, 0},
	} {
		if _, err := sqlite.Limit(conn, limit.id, limit.value); err != nil {
			return nil, fmt.Errorf("sqlite worker: engine limits unavailable")
		}
	}
	rows, err := conn.QueryContext(ctx, p.SQL)
	if err != nil {
		return nil, fmt.Errorf("query execution failed: %w", err)
	}
	defer rows.Close()

	cols, err := rows.Columns()
	if err != nil {
		return nil, err
	}

	var results []map[string]interface{}
	totalBytes := 0
	for rows.Next() {
		if len(results) >= 1000 {
			return nil, fmt.Errorf("sqlite worker: row limit exceeded")
		}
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
			valueBytes := 0
			switch value := val.(type) {
			case []byte:
				valueBytes = len(value)
			case string:
				valueBytes = len(value)
			default:
				valueBytes = len(fmt.Sprint(value))
			}
			totalBytes += valueBytes + len(col)
			if totalBytes > 1<<20 {
				return nil, fmt.Errorf("sqlite worker: result exceeds output limit")
			}
			if b, ok := val.([]byte); ok {
				rowMap[col] = string(b)
			} else {
				rowMap[col] = val
			}
		}
		results = append(results, rowMap)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("sqlite worker: incomplete query result: %w", err)
	}

	result, err := json.Marshal(map[string]interface{}{
		"columns": cols,
		"rows":    results,
		"count":   len(results),
	})
	if err != nil || len(result) > 1<<20 {
		return nil, fmt.Errorf("sqlite worker: encoded result exceeds output limit")
	}
	return result, nil
}
