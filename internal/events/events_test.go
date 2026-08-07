package events

import (
	"os"
	"testing"
)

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
