package provenance

import (
	"bytes"
	"path/filepath"
	"runtime"
	"testing"
	"time"

	"github.com/intern_ali/aegismcp/internal/identity"
)

func TestRepeatedManagedContentSharesBytesWithoutSharingAuthority(t *testing.T) {
	s := NewStore(100)
	body := bytes.Repeat([]byte("x"), 1<<20)
	var first, last *Object
	for i := 0; i < 40; i++ {
		o, err := s.Register("owner", identity.ClassConfidential, "synthetic-source", nil, body, time.Hour, 1)
		if err != nil {
			t.Fatalf("identical content needlessly exhausted memory: %v", err)
		}
		if first == nil {
			first = o
		}
		last = o
	}
	if first.ID == last.ID || s.contentBytes != len(body) {
		t.Fatal("identities were merged or shared bytes counted repeatedly")
	}
	other, err := s.Register("other-owner", identity.ClassRestricted, "synthetic-source", nil, body, time.Hour, 1)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := s.Resolve(other.ID, "owner"); err == nil {
		t.Fatal("shared storage granted cross-owner access")
	}
	if _, err := s.Resolve(first.ID, "other-owner"); err == nil {
		t.Fatal("shared storage downgraded ownership")
	}
	copy, err := s.ResolveContent(first.ID, "owner")
	if err != nil {
		t.Fatal(err)
	}
	copy[0] = 'z'
	body[1] = 'z'
	resolved, err := s.ResolveContent(last.ID, "owner")
	if err != nil || resolved[0] != 'x' || resolved[1] != 'x' {
		t.Fatal("caller mutation changed shared immutable bytes")
	}
	s.objects[first.ID].ExpiresAt = time.Now().Add(-time.Second)
	if s.Expire() != 1 || s.contentBytes != 1<<20 {
		t.Fatal("expiring one handle freed another handle's content")
	}
	if _, err := s.ResolveContent(last.ID, "owner"); err != nil {
		t.Fatal(err)
	}
}

func TestDistinctContentStillHasAggregateLimitAndExpiryReclaims(t *testing.T) {
	s := NewStore(100)
	body := make([]byte, 1<<20)
	var first *Object
	for i := 0; i < 32; i++ {
		body[0] = byte(i)
		o, err := s.Register("owner", identity.ClassPublic, "synthetic-source", nil, body, time.Hour, 1)
		if err != nil {
			t.Fatal(err)
		}
		if first == nil {
			first = o
		}
	}
	body[0] = 99
	if _, err := s.Register("owner", identity.ClassPublic, "synthetic-source", nil, body, time.Hour, 1); err == nil {
		t.Fatal("distinct content bypassed 32 MiB budget")
	}
	s.objects[first.ID].ExpiresAt = time.Now().Add(-time.Second)
	if _, err := s.Register("owner", identity.ClassPublic, "synthetic-source", nil, body, time.Hour, 1); err != nil {
		t.Fatalf("expired content not reclaimed on admission pressure: %v", err)
	}
}

func TestSharedContentRecoveryPreservesBindings(t *testing.T) {
	if runtime.GOOS != "windows" {
		t.Skip("persistent content uses Windows DPAPI")
	}
	path := filepath.Join(t.TempDir(), "provenance.db")
	s, err := Open(path, 100)
	if err != nil {
		t.Fatal(err)
	}
	body := bytes.Repeat([]byte("x"), 64<<10)
	var ids []string
	for i := 0; i < 4; i++ {
		o, err := s.Register("owner", identity.ClassConfidential, "synthetic-source", nil, body, time.Hour, 1)
		if err != nil {
			s.Close()
			t.Fatal(err)
		}
		ids = append(ids, o.ID)
	}
	if err := s.Close(); err != nil {
		t.Fatal(err)
	}
	s, err = Open(path, 100)
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	if s.contentBytes != len(body) || s.blobRefs[hashContent(body)] != 4 {
		t.Fatal("recovery lost sharing or reference counts")
	}
	for _, id := range ids {
		o, err := s.Resolve(id, "owner")
		if err != nil || o.Classification != identity.ClassConfidential {
			t.Fatal("recovery changed object authority")
		}
	}
}
