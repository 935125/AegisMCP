package provenance

import (
	"bytes"
	"database/sql"
	"encoding/json"
	"fmt"
	"os"
	"reflect"
	"strings"
	"time"

	"github.com/intern_ali/aegismcp/internal/dpapi"
	"github.com/intern_ali/aegismcp/internal/identity"
	_ "modernc.org/sqlite"
)

// Open creates a DPAPI-encrypted Windows-native durable store. DPAPI has the
// current-user scope: it does not exclude a hostile process with the same user.
// Metadata remains readable for management queries; the encrypted envelope
// binds it to the content and rejects database-only substitution on restart.
func Open(path string, maxObjects int) (*Store, error) {
	if _, err := dpapi.Encrypt([]byte("AegisMCP provenance storage probe")); err != nil {
		return nil, fmt.Errorf("provenance: encrypted storage unavailable: %w", err)
	}
	f, err := os.OpenFile(path, os.O_CREATE|os.O_RDWR, 0600)
	if err != nil {
		return nil, fmt.Errorf("provenance: open storage file: %w", err)
	}
	if err := f.Close(); err != nil {
		return nil, err
	}
	db, err := sql.Open("sqlite", path)
	if err != nil {
		return nil, err
	}
	db.SetMaxOpenConns(1)
	for _, pragma := range []string{"PRAGMA journal_mode=WAL", "PRAGMA synchronous=FULL", "PRAGMA busy_timeout=5000"} {
		if _, err := db.Exec(pragma); err != nil {
			db.Close()
			return nil, fmt.Errorf("provenance: configure storage: %w", err)
		}
	}
	s := NewStore(maxObjects)
	if err := s.SetDB(db); err != nil {
		db.Close()
		return nil, err
	}
	s.ownedDB = true
	return s, nil
}

// Close only closes a database opened by Open; SetDB ownership stays with its caller.
func (s *Store) Close() error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.db != nil && s.ownedDB {
		return s.db.Close()
	}
	return nil
}

type encryptedObject struct {
	Version int     `json:"version"`
	Object  *Object `json:"object"`
	Content []byte  `json:"content"`
}

func encryptObject(object *Object, body []byte) (string, error) {
	plain, err := json.Marshal(encryptedObject{Version: 1, Object: object, Content: body})
	if err != nil {
		return "", err
	}
	defer func() {
		for i := range plain {
			plain[i] = 0
		}
	}()
	cipher, err := dpapi.Encrypt(plain)
	if err != nil {
		return "", err
	}
	return "dpapi-v1:" + cipher, nil
}

func decryptObject(object *Object, cipher []byte) ([]byte, error) {
	if !strings.HasPrefix(string(cipher), "dpapi-v1:") || len(cipher) > maxContentBytes*3 {
		return nil, fmt.Errorf("provenance: unsupported persisted encryption format")
	}
	plain, err := dpapi.Decrypt(strings.TrimPrefix(string(cipher), "dpapi-v1:"))
	if err != nil {
		return nil, fmt.Errorf("provenance: durable content decryption failed")
	}
	defer func() {
		for i := range plain {
			plain[i] = 0
		}
	}()
	var envelope encryptedObject
	if err := json.Unmarshal(plain, &envelope); err != nil || envelope.Version != 1 || envelope.Object == nil || !reflect.DeepEqual(object, envelope.Object) || len(envelope.Content) > maxContentBytes {
		return nil, fmt.Errorf("provenance: durable object binding mismatch")
	}
	return envelope.Content, nil
}

// setDBLocked performs transactional schema migration and verifies a persisted
// DAG before publishing it. Legacy unchecked metadata cannot become trusted
// lineage simply by restarting the service.
func (s *Store) setDBLocked(db *sql.DB) error {
	if db == nil {
		return fmt.Errorf("provenance: nil database")
	}
	if len(s.objects) != 0 || s.db != nil {
		return fmt.Errorf("provenance: configure database before registering objects")
	}
	tx, err := db.Begin()
	if err != nil {
		return fmt.Errorf("provenance: begin migration: %w", err)
	}
	defer tx.Rollback()
	if _, err := tx.Exec(`CREATE TABLE IF NOT EXISTS provenance_objects (
		id TEXT PRIMARY KEY, context_id TEXT NOT NULL, classification INTEGER NOT NULL,
		source TEXT NOT NULL, parents_json TEXT NOT NULL, transformation TEXT NOT NULL,
		content_hash TEXT NOT NULL, created_at TEXT NOT NULL, expires_at TEXT,
		policy_version INTEGER NOT NULL, source_classification INTEGER,
		content_blob BLOB, lineage_verified INTEGER NOT NULL DEFAULT 0
	)`); err != nil {
		return fmt.Errorf("provenance: create schema: %w", err)
	}
	rows, err := tx.Query(`PRAGMA table_info(provenance_objects)`)
	if err != nil {
		return err
	}
	columns := make(map[string]bool)
	for rows.Next() {
		var cid, notnull, pk int
		var name, typ string
		var def interface{}
		if err := rows.Scan(&cid, &name, &typ, &notnull, &def, &pk); err != nil {
			rows.Close()
			return err
		}
		columns[name] = true
	}
	err = rows.Err()
	rows.Close()
	if err != nil {
		return err
	}
	for _, col := range []struct{ name, definition string }{
		{"source_classification", "INTEGER"}, {"content_blob", "BLOB"}, {"lineage_verified", "INTEGER NOT NULL DEFAULT 0"},
	} {
		if !columns[col.name] {
			if _, err := tx.Exec("ALTER TABLE provenance_objects ADD COLUMN " + col.name + " " + col.definition); err != nil {
				return fmt.Errorf("provenance: migrate schema: %w", err)
			}
		}
	}
	if _, err := tx.Exec(`CREATE INDEX IF NOT EXISTS idx_prov_context ON provenance_objects(context_id)`); err != nil {
		return err
	}
	objects, content, depth, err := s.load(tx)
	if err != nil {
		return err
	}
	if err := tx.Commit(); err != nil {
		return fmt.Errorf("provenance: commit migration: %w", err)
	}
	s.objects, s.content, s.depth, s.db = objects, content, depth, db
	for id, body := range content {
		hash := objects[id].ContentHash
		if _, exists := s.blobs[hash]; !exists {
			s.blobs[hash] = body
			s.contentBytes += len(body)
		}
		s.blobRefs[hash]++
	}
	return nil
}

func (s *Store) load(tx *sql.Tx) (map[string]*Object, map[string][]byte, map[string]int, error) {
	objects := make(map[string]*Object)
	content := make(map[string][]byte)
	depth := make(map[string]int)
	rows, err := tx.Query(`SELECT id, context_id, classification, source, parents_json, transformation,
		content_hash, created_at, expires_at, policy_version, source_classification, content_blob, lineage_verified
		FROM provenance_objects`)
	if err != nil {
		return nil, nil, nil, err
	}
	defer rows.Close()
	totalBytes := 0
	interned := make(map[string][]byte)
	for rows.Next() {
		if len(objects) >= s.maxSize {
			return nil, nil, nil, fmt.Errorf("provenance: persisted store exceeds object limit")
		}
		o := &Object{}
		var class, verified int
		var sourceClass sql.NullInt64
		var parents, created string
		var expires sql.NullString
		var body []byte
		if err := rows.Scan(&o.ID, &o.ContextID, &class, &o.Source, &parents, &o.Transformation,
			&o.ContentHash, &created, &expires, &o.PolicyVersion, &sourceClass, &body, &verified); err != nil {
			return nil, nil, nil, fmt.Errorf("provenance: read object: %w", err)
		}
		if verified != 1 || !sourceClass.Valid || body == nil || class < 0 || class > int(identity.ClassSecret) || sourceClass.Int64 < 0 || sourceClass.Int64 > int64(identity.ClassSecret) {
			return nil, nil, nil, fmt.Errorf("provenance: unverified or incomplete persisted object")
		}
		o.Classification, o.SourceClassification = identity.Classification(class), identity.Classification(sourceClass.Int64)
		if err := json.Unmarshal([]byte(parents), &o.Parents); err != nil {
			return nil, nil, nil, fmt.Errorf("provenance: malformed persisted parents")
		}
		o.CreatedAt, err = time.Parse(time.RFC3339Nano, created)
		if err != nil {
			return nil, nil, nil, fmt.Errorf("provenance: malformed persisted creation time")
		}
		o.ExpiresAt, err = time.Parse(time.RFC3339Nano, expires.String)
		if err != nil || !o.ExpiresAt.After(o.CreatedAt) || !validID(o.ID) || strings.TrimSpace(o.ContextID) == "" || len(o.ContextID) > 256 || strings.TrimSpace(o.Source) == "" || len(o.Source) > 4096 || o.PolicyVersion <= 0 || len(o.Parents) > maxParents || !allowedTransform(o.Transformation) {
			return nil, nil, nil, fmt.Errorf("provenance: invalid persisted object")
		}
		o.LineageVerified = true
		body, err = decryptObject(o, body)
		if err != nil || hashContent(body) != o.ContentHash {
			return nil, nil, nil, fmt.Errorf("provenance: persisted content or metadata integrity failed")
		}
		if shared, exists := interned[o.ContentHash]; exists {
			if !bytes.Equal(shared, body) {
				return nil, nil, nil, fmt.Errorf("provenance: persisted content collision")
			}
			body = shared
		} else {
			body = append([]byte{}, body...)
			interned[o.ContentHash] = body
			totalBytes += len(body)
		}
		if totalBytes > maxTotalContentBytes {
			return nil, nil, nil, fmt.Errorf("provenance: persisted content memory limit exceeded")
		}
		objects[o.ID], content[o.ID] = o, body
	}
	if err := rows.Err(); err != nil {
		return nil, nil, nil, err
	}
	// Verify the whole DAG, including expired parents, for durable lineage.
	visiting := make(map[string]bool)
	var visit func(string, int) (int, error)
	visit = func(id string, level int) (int, error) {
		if level > maxLineageDepth || visiting[id] {
			return 0, fmt.Errorf("provenance: cyclic or excessively deep persisted lineage")
		}
		if d := depth[id]; d > 0 {
			return d, nil
		}
		o, ok := objects[id]
		if !ok {
			return 0, fmt.Errorf("provenance: missing persisted parent")
		}
		visiting[id] = true
		d, effective := 1, o.SourceClassification
		seen := make(map[string]bool)
		for _, pid := range o.Parents {
			p, ok := objects[pid]
			if !ok || seen[pid] || p.ContextID != o.ContextID || p.CreatedAt.After(o.CreatedAt) || p.ExpiresAt.Before(o.ExpiresAt) {
				return 0, fmt.Errorf("provenance: invalid persisted parent binding")
			}
			seen[pid] = true
			pd, err := visit(pid, level+1)
			if err != nil {
				return 0, err
			}
			if pd+1 > d {
				d = pd + 1
			}
			effective = identity.Join(effective, p.Classification)
		}
		if d > maxLineageDepth || effective != o.Classification {
			return 0, fmt.Errorf("provenance: invalid persisted classification or depth")
		}
		visiting[id] = false
		depth[id] = d
		return d, nil
	}
	for id := range objects {
		if _, err := visit(id, 1); err != nil {
			return nil, nil, nil, err
		}
	}
	return objects, content, depth, nil
}
