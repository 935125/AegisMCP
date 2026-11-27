package provenance_test

import (
	"bytes"
	"database/sql"
	"encoding/json"
	"fmt"
	"math/rand"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/intern_ali/aegismcp/internal/identity"
	"github.com/intern_ali/aegismcp/internal/provenance"
	_ "modernc.org/sqlite"
)

func register(t *testing.T, s *provenance.Store, owner string, class identity.Classification, body string) *provenance.Object {
	t.Helper()
	o, err := s.Register(owner, class, "synthetic-fixture", nil, []byte(body), time.Hour, 1)
	if err != nil {
		t.Fatal(err)
	}
	return o
}

func TestInvalidParentReferencesFailClosed(t *testing.T) {
	s := provenance.NewStore(100)
	foreign := register(t, s, "victim", identity.ClassConfidential, "SYNTHETIC confidential")
	for _, parents := range [][]string{{"data_missing"}, {foreign.ID}, {foreign.ID, foreign.ID}} {
		before := s.Count()
		if o, err := s.Register("attacker", identity.ClassPublic, "fixture", parents, []byte("laundered"), time.Hour, 1); err == nil || o != nil {
			t.Fatalf("invalid parents accepted: %v", parents)
		}
		if s.Count() != before {
			t.Fatal("denied registration mutated store")
		}
	}
	if _, err := s.Transform([]string{foreign.ID}, provenance.TransformDeclassified, "victim", []byte("lowered"), time.Hour, 1); err == nil {
		t.Fatal("declassification transformation bypass accepted")
	}
	if _, err := s.Transform([]string{foreign.ID}, provenance.TransformationType("WORKER_INVENTED"), "victim", []byte("lowered"), time.Hour, 1); err == nil {
		t.Fatal("unknown transformation accepted")
	}
}

func TestReturnedMetadataAndContentAreImmutableSnapshots(t *testing.T) {
	s := provenance.NewStore(100)
	parent := register(t, s, "owner", identity.ClassConfidential, "SYNTHETIC protected")
	parent.Classification, parent.ContextID, parent.LineageVerified = identity.ClassPublic, "attacker", false
	original, err := s.Resolve(parent.ID, "owner")
	if err != nil || original.Classification != identity.ClassConfidential {
		t.Fatal("returned metadata mutated protected object")
	}
	parents := []string{original.ID}
	child, err := s.Register("owner", identity.ClassPublic, "fixture", parents, []byte("derived"), time.Hour, 1)
	if err != nil {
		t.Fatal(err)
	}
	parents[0], child.Parents[0] = "attacker-parent", "attacker-parent"
	ancestors, err := s.Ancestors(child.ID)
	if err != nil || len(ancestors) != 2 {
		t.Fatalf("parent alias changed DAG: %v", err)
	}
	ancestors[0].Classification = identity.ClassPublic
	ancestors[0].Parents[0] = "attacker-parent"
	if err := s.EvaluateTransfer(child.ID, "owner", "public"); err == nil {
		t.Fatal("ancestor snapshot mutation downgraded classification")
	}
	body, err := s.ResolveContent(child.ID, "owner")
	if err != nil {
		t.Fatal(err)
	}
	body[0] = '!'
	if err := s.ValidateContent(child.ID, "owner", []byte("derived")); err != nil {
		t.Fatal("content snapshot mutated stored bytes")
	}
	if err := s.ValidateContent(child.ID, "owner", []byte("substituted")); err == nil {
		t.Fatal("content substitution accepted")
	}
	if _, err := s.ResolveContent(child.ID, "attacker"); err == nil {
		t.Fatal("cross-context content read accepted")
	}
	if _, err := s.AncestorsForContext(child.ID, "attacker"); err == nil {
		t.Fatal("cross-context lineage read accepted")
	}
}

func TestExpiredParentsCannotCreateLongLivedChildren(t *testing.T) {
	s := provenance.NewStore(100)
	p, err := s.Register("owner", identity.ClassConfidential, "fixture", nil, []byte("SYNTHETIC protected"), 20*time.Millisecond, 1)
	if err != nil {
		t.Fatal(err)
	}
	child, err := s.Transform([]string{p.ID}, provenance.TransformRedact, "owner", []byte("redacted"), time.Hour, 1)
	if err != nil || child.ExpiresAt.After(p.ExpiresAt) {
		t.Fatal("child outlives parent")
	}
	time.Sleep(time.Until(p.ExpiresAt) + time.Millisecond)
	if _, err := s.Transform([]string{p.ID}, provenance.TransformRedact, "owner", nil, time.Hour, 1); err == nil {
		t.Fatal("expired parent transformation accepted")
	}
	if _, err := s.Register("owner", identity.ClassPublic, "fixture", []string{p.ID}, nil, time.Hour, 1); err == nil {
		t.Fatal("expired parent registration accepted")
	}
	if err := s.EvaluateTransfer(child.ID, "owner", "restricted"); err == nil {
		t.Fatal("expired descendant transfer accepted")
	}
	if n := s.Expire(); n != 2 {
		t.Fatalf("expiry removed %d objects, expected 2", n)
	}
}

func TestObjectValidationAndGraphBounds(t *testing.T) {
	for _, tt := range []struct {
		name, owner string
		class       identity.Classification
		ttl         time.Duration
		version     int
		body        []byte
	}{
		{"empty-owner", "", identity.ClassPublic, time.Hour, 1, nil},
		{"invalid-class", "owner", identity.Classification(255), time.Hour, 1, nil},
		{"zero-ttl", "owner", identity.ClassPublic, 0, 1, nil},
		{"negative-ttl", "owner", identity.ClassPublic, -time.Hour, 1, nil},
		{"zero-policy", "owner", identity.ClassPublic, time.Hour, 0, nil},
		{"oversized", "owner", identity.ClassPublic, time.Hour, 1, make([]byte, 1024*1024+1)},
	} {
		t.Run(tt.name, func(t *testing.T) {
			s := provenance.NewStore(200)
			if _, err := s.Register(tt.owner, tt.class, "fixture", nil, tt.body, tt.ttl, tt.version); err == nil || s.Count() != 0 {
				t.Fatal("invalid object registration accepted")
			}
		})
	}
	s := provenance.NewStore(200)
	p := register(t, s, "owner", identity.ClassPublic, "root")
	for i := 1; i < 128; i++ {
		var err error
		p, err = s.Transform([]string{p.ID}, provenance.TransformFilter, "owner", []byte("next"), time.Hour, 1)
		if err != nil {
			t.Fatal(err)
		}
	}
	if _, err := s.Transform([]string{p.ID}, provenance.TransformFilter, "owner", nil, time.Hour, 1); err == nil {
		t.Fatal("unbounded lineage depth accepted")
	}
}

func TestManagedTrustedTransformsPreserveJoin(t *testing.T) {
	s := provenance.NewStore(100)
	jsonObject := register(t, s, "owner", identity.ClassConfidential, `{"name":"fixture","private":"SYNTHETIC"}`)
	jsonArray := register(t, s, "owner", identity.ClassConfidential, `[{"kind":"a","value":"one"},{"kind":"b","value":"two"}]`)
	text := register(t, s, "owner", identity.ClassConfidential, "SYNTHETIC protected \u00e9 document")
	for _, tt := range []struct {
		kind    provenance.TransformationType
		parents []string
		options provenance.TransformOptions
		want    string
	}{
		{provenance.TransformConcat, []string{jsonObject.ID, text.ID}, provenance.TransformOptions{}, "\n"},
		{provenance.TransformProject, []string{jsonObject.ID}, provenance.TransformOptions{Fields: []string{"name"}}, `{"name":"fixture"}`},
		{provenance.TransformRedact, []string{text.ID}, provenance.TransformOptions{Redact: []string{"SYNTHETIC"}}, "[REDACTED] protected"},
		{provenance.TransformFilter, []string{jsonArray.ID}, provenance.TransformOptions{FilterField: "kind", FilterValue: "a"}, `[{"kind":"a","value":"one"}]`},
		{provenance.TransformMetadata, []string{text.ID}, provenance.TransformOptions{}, "content_hash"},
		{provenance.TransformSummarize, []string{text.ID}, provenance.TransformOptions{MaxBytes: 9}, "SYNTHETIC"},
	} {
		t.Run(string(tt.kind), func(t *testing.T) {
			o, err := s.ExecuteTransform(tt.parents, tt.kind, "owner", tt.options, time.Hour, 1)
			if err != nil || o.Classification != identity.ClassConfidential || !o.LineageVerified {
				t.Fatalf("trusted transformation failed or lowered classification: %v", err)
			}
			body, err := s.ResolveContent(o.ID, "owner")
			if err != nil || !strings.Contains(string(body), tt.want) {
				t.Fatalf("unexpected transformed content %q: %v", body, err)
			}
			if err := s.EvaluateTransfer(o.ID, "owner", "public"); err == nil {
				t.Fatal("transformed confidential bytes became exportable")
			}
		})
	}
}

func TestRandomizedMonotonicLineageAndOwnership(t *testing.T) {
	rng := rand.New(rand.NewSource(3102026))
	s := provenance.NewStore(2000)
	var objects []*provenance.Object
	for i := 0; i < 900; i++ {
		class := identity.Classification(rng.Intn(4))
		owner := fmt.Sprintf("owner-%d", rng.Intn(3))
		var parents []string
		want := class
		for n := 0; n < rng.Intn(4); n++ {
			if len(objects) == 0 {
				break
			}
			p := objects[rng.Intn(len(objects))]
			if p.ContextID == owner && !contains(parents, p.ID) {
				parents = append(parents, p.ID)
				want = identity.Join(want, p.Classification)
			}
		}
		o, err := s.Register(owner, class, "synthetic randomized", parents, []byte("fixture"), time.Hour, 1)
		if err != nil || o.Classification != want {
			t.Fatalf("iteration %d violated inheritance: %v", i, err)
		}
		objects = append(objects, o)
		if _, err := s.Resolve(o.ID, owner+"-attacker"); err == nil {
			t.Fatalf("iteration %d permitted cross-owner access", i)
		}
		for d := identity.ClassPublic; d <= identity.ClassRestricted; d++ {
			err := s.EvaluateTransfer(o.ID, owner, d.String())
			if (err == nil) != (want <= d) {
				t.Fatalf("iteration %d flow decision differs from lattice", i)
			}
		}
	}
}

func contains(values []string, target string) bool {
	for _, value := range values {
		if value == target {
			return true
		}
	}
	return false
}

func TestConcurrentSnapshotMutationCannotAffectAuthorization(t *testing.T) {
	s := provenance.NewStore(1000)
	p := register(t, s, "owner", identity.ClassConfidential, "SYNTHETIC protected")
	var wg sync.WaitGroup
	for i := 0; i < 20; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for n := 0; n < 30; n++ {
				o, err := s.Resolve(p.ID, "owner")
				if err != nil {
					t.Error(err)
					return
				}
				o.Classification = identity.ClassPublic
				if err := s.EvaluateTransfer(p.ID, "owner", "public"); err == nil {
					t.Error("concurrent mutation permitted write-down")
				}
			}
		}()
	}
	wg.Wait()
}

func openDB(t *testing.T) *sql.DB {
	t.Helper()
	if runtime.GOOS != "windows" {
		t.Skip("durable provenance requires Windows DPAPI; in-memory IFC tests remain portable")
	}
	db, err := sql.Open("sqlite", filepath.Join(t.TempDir(), "provenance.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { db.Close() })
	return db
}

func TestDurableDAGRestartsAndFailureDoesNotPublish(t *testing.T) {
	db := openDB(t)
	s := provenance.NewStore(100)
	if err := s.SetDB(db); err != nil {
		t.Fatal(err)
	}
	p := register(t, s, "owner", identity.ClassConfidential, "SYNTHETIC persisted")
	child, err := s.ExecuteTransform([]string{p.ID}, provenance.TransformMetadata, "owner", provenance.TransformOptions{}, time.Hour, 1)
	if err != nil {
		t.Fatal(err)
	}
	restarted := provenance.NewStore(100)
	if err := restarted.SetDB(db); err != nil {
		t.Fatal(err)
	}
	if err := restarted.EvaluateTransfer(child.ID, "owner", "public"); err == nil {
		t.Fatal("restart lost confidential lineage")
	}
	body, err := restarted.ResolveContent(p.ID, "owner")
	if err != nil || !bytes.Equal(body, []byte("SYNTHETIC persisted")) {
		t.Fatal("restart lost managed content")
	}
	var encrypted []byte
	if err := db.QueryRow(`SELECT content_blob FROM provenance_objects WHERE id = ?`, p.ID).Scan(&encrypted); err != nil || !bytes.HasPrefix(encrypted, []byte("dpapi-v1:")) || bytes.Contains(encrypted, []byte("SYNTHETIC persisted")) {
		t.Fatal("managed content was not encrypted before persistence")
	}
	var rawParents string
	if err := db.QueryRow(`SELECT parents_json FROM provenance_objects WHERE id = ?`, child.ID).Scan(&rawParents); err != nil || !json.Valid([]byte(rawParents)) {
		t.Fatal("parents persisted as invalid JSON")
	}
	before := restarted.Count()
	if err := db.Close(); err != nil {
		t.Fatal(err)
	}
	if o, err := restarted.Register("owner", identity.ClassPublic, "fixture", nil, []byte("denied"), time.Hour, 1); err == nil || o != nil || restarted.Count() != before {
		t.Fatal("failed durable write published a managed object")
	}
}

func TestDurableCorruptionAndLegacyRecordsFailClosed(t *testing.T) {
	for _, mutation := range []string{
		`UPDATE provenance_objects SET classification = 0`,
		`UPDATE provenance_objects SET classification = 0, source_classification = 0`,
		`UPDATE provenance_objects SET content_blob = X'616c7465726564'`,
		`UPDATE provenance_objects SET context_id = ''`,
		`UPDATE provenance_objects SET lineage_verified = 0`,
		`UPDATE provenance_objects SET parents_json = '["data_missing"]'`,
		`UPDATE provenance_objects SET parents_json = '["' || id || '"]'`,
	} {
		t.Run(mutation, func(t *testing.T) {
			db := openDB(t)
			s := provenance.NewStore(100)
			if err := s.SetDB(db); err != nil {
				t.Fatal(err)
			}
			register(t, s, "owner", identity.ClassConfidential, "SYNTHETIC fixture")
			if _, err := db.Exec(mutation); err != nil {
				t.Fatal(err)
			}
			restarted := provenance.NewStore(100)
			if err := restarted.SetDB(db); err == nil || restarted.Count() != 0 {
				t.Fatal("corrupt or unverified persisted state accepted")
			}
		})
	}
}

func TestOpenEncryptedStoreLifecycle(t *testing.T) {
	if runtime.GOOS != "windows" {
		t.Skip("durable provenance requires Windows DPAPI")
	}
	path := filepath.Join(t.TempDir(), "managed.db")
	s, err := provenance.Open(path, 100)
	if err != nil {
		t.Fatal(err)
	}
	o := register(t, s, "owner", identity.ClassRestricted, "SYNTHETIC durable document")
	if err := s.Close(); err != nil {
		t.Fatal(err)
	}
	restarted, err := provenance.Open(path, 100)
	if err != nil {
		t.Fatal(err)
	}
	defer restarted.Close()
	if err := restarted.EvaluateTransfer(o.ID, "owner", "public"); err == nil {
		t.Fatal("restart downgraded restricted object")
	}
}

// The seed corpus exercises parsers/UTF-8 boundaries and fail-closed unknown
// transformation handling. Fuzz runs remain bounded independently of the input.
func FuzzManagedTransformArguments(f *testing.F) {
	f.Add([]byte(`{"fields":["name"]}`), uint8(0))
	f.Add([]byte(`{"redact":["fixture"]}`), uint8(1))
	f.Add([]byte(`{"max_bytes":10}`), uint8(2))
	f.Add([]byte(`{"fields":["private"]}`), uint8(3))
	f.Fuzz(func(t *testing.T, raw []byte, operation uint8) {
		if len(raw) > 4096 {
			return
		}
		var options provenance.TransformOptions
		if json.Unmarshal(raw, &options) != nil {
			return
		}
		s := provenance.NewStore(8)
		p := register(t, s, "owner", identity.ClassRestricted, `{"name":"fixture","private":"SYNTHETIC"}`)
		transforms := []provenance.TransformationType{provenance.TransformProject, provenance.TransformRedact, provenance.TransformSummarize, provenance.TransformDeclassified}
		o, err := s.ExecuteTransform([]string{p.ID}, transforms[int(operation)%len(transforms)], "owner", options, time.Hour, 1)
		if err != nil {
			if s.Count() != 1 {
				t.Fatal("rejected transform mutated store")
			}
			return
		}
		if o.Classification != identity.ClassRestricted || s.EvaluateTransfer(o.ID, "owner", "public") == nil {
			t.Fatal("fuzzed transform permitted write-down")
		}
		if _, err := s.ResolveContent(o.ID, "attacker"); err == nil {
			t.Fatal("fuzzed transform bypassed ownership")
		}
	})
}
