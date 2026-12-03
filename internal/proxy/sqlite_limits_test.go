package proxy

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"path/filepath"
	"testing"

	"modernc.org/sqlite"
	sqlite3 "modernc.org/sqlite/lib"
)

func TestSQLiteBoundsValuesBeforeMaterializing(t *testing.T) {
	path := filepath.Join(t.TempDir(), "synthetic.db")
	db, err := sql.Open("sqlite", path)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := db.Exec("CREATE TABLE fixture(value TEXT)"); err != nil {
		t.Fatal(err)
	}
	if err := db.Close(); err != nil {
		t.Fatal(err)
	}
	w, err := NewSQLiteWorker(path)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { w.Close() })
	// Recreate the underlying connection between calls: each admitted connection
	// needs engine limits, including replacements made by database/sql.
	w.db.SetMaxIdleConns(0)
	for _, query := range []string{"SELECT zeroblob(2097152)", "SELECT randomblob(2097152)", "SELECT hex(zeroblob(786432))"} {
		args, _ := json.Marshal(map[string]string{"sql": query})
		_, err := w.Execute(context.Background(), "query", args)
		var engineError *sqlite.Error
		if !errors.As(err, &engineError) || engineError.Code() != sqlite3.SQLITE_TOOBIG {
			t.Fatalf("%s: value must be rejected inside SQLite before Go materialization: %v", query, err)
		}
	}
	result, err := w.Execute(context.Background(), "query", json.RawMessage(`{"sql":"SELECT 42 AS value"}`))
	if err != nil || !json.Valid(result) {
		t.Fatalf("bounded read failed: %v", err)
	}
}
