package events

import (
	"os"
	"path/filepath"
	"testing"
)

func TestQueueRecovery(t *testing.T) {
	dir := t.TempDir()
	queue := filepath.Join(dir, "events")
	if err := os.Mkdir(queue, 0o700); err != nil {
		t.Fatal(err)
	}
	for _, filename := range []string{".partial.json", "0000.json"} {
		if err := os.WriteFile(filepath.Join(queue, filename), []byte("{"), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	s := NewSpool(dir, 2)
	if err := s.Put(Event{ID: "valid"}); err != nil {
		t.Fatal(err)
	}
	s = NewSpool(dir, 2)
	items, err := s.List(1)
	if err != nil || len(items) != 1 || items[0].Event.ID != "valid" {
		t.Fatalf("valid event blocked after restart: %v %v", items, err)
	}
	if _, err := os.Stat(filepath.Join(queue, "0000.json.corrupt")); err != nil {
		t.Fatal(err)
	}
	if err := s.Put(Event{ID: "next"}); err != nil {
		t.Fatal(err)
	}
	if err := s.Put(Event{}); err == nil {
		t.Fatal("expected full queue")
	}
	if err := s.Remove(items); err != nil {
		t.Fatal(err)
	}
	if err := s.Put(Event{ID: "last"}); err != nil {
		t.Fatal(err)
	}
}

func TestSpoolRoundTrip(t *testing.T) {
	dir := t.TempDir()
	if err := os.MkdirAll(dir+"/events", 0o700); err != nil {
		t.Fatal(err)
	}
	spool := NewSpool(dir, 10)
	if err := spool.Put(Event{AgentID: "a", ServiceID: "s", Service: "ssh"}); err != nil {
		t.Fatal(err)
	}
	pending, err := spool.List(10)
	if err != nil {
		t.Fatal(err)
	}
	if len(pending) != 1 || pending[0].Event.AgentID != "a" {
		t.Fatalf("unexpected pending events: %#v", pending)
	}
	if err := spool.Remove(pending); err != nil {
		t.Fatal(err)
	}
	pending, err = spool.List(10)
	if err != nil || len(pending) != 0 {
		t.Fatalf("spool was not empty: %#v, %v", pending, err)
	}
}

func TestSpoolLimit(t *testing.T) {
	dir := t.TempDir()
	if err := os.MkdirAll(dir+"/events", 0o700); err != nil {
		t.Fatal(err)
	}
	spool := NewSpool(dir, 1)
	if err := spool.Put(Event{AgentID: "a"}); err != nil {
		t.Fatal(err)
	}
	if err := spool.Put(Event{AgentID: "b"}); err == nil {
		t.Fatal("expected spool limit error")
	}
}
