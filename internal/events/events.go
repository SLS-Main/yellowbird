package events

import (
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"time"
)

type Event struct {
	ID         string            `json:"id"`
	AgentID    string            `json:"agent_id"`
	ServiceID  string            `json:"service_id"`
	Service    string            `json:"service"`
	OccurredAt time.Time         `json:"occurred_at"`
	RemoteAddr string            `json:"remote_addr"`
	LocalAddr  string            `json:"local_addr"`
	Action     string            `json:"action"`
	Payload    string            `json:"payload,omitempty"`
	Metadata   map[string]string `json:"metadata,omitempty"`
}

type Spool struct {
	dir      string
	maxItems int
	mu       sync.Mutex
}

func NewSpool(dir string, maxItems int) *Spool {
	return &Spool{dir: filepath.Join(dir, "events"), maxItems: maxItems}
}

func (s *Spool) Put(event Event) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	entries, err := os.ReadDir(s.dir)
	if err != nil {
		return fmt.Errorf("inspect event spool: %w", err)
	}
	count := 0
	for _, entry := range entries {
		if !entry.IsDir() && strings.HasSuffix(entry.Name(), ".json") {
			count++
		}
	}
	if count >= s.maxItems {
		return fmt.Errorf("event spool limit of %d reached", s.maxItems)
	}
	Normalize(&event)
	b, err := json.Marshal(event)
	if err != nil {
		return err
	}
	name := fmt.Sprintf("%020d-%s.json", event.OccurredAt.UnixNano(), event.ID)
	tmp := filepath.Join(s.dir, "."+name)
	if err := os.WriteFile(tmp, b, 0o600); err != nil {
		return fmt.Errorf("write event: %w", err)
	}
	if err := os.Rename(tmp, filepath.Join(s.dir, name)); err != nil {
		return fmt.Errorf("commit event: %w", err)
	}
	return nil
}

func Normalize(event *Event) {
	if event.ID == "" {
		event.ID = newID()
	}
	if event.OccurredAt.IsZero() {
		event.OccurredAt = time.Now().UTC()
	}
}

type Pending struct {
	Path  string
	Event Event
}

func (s *Spool) List(limit int) ([]Pending, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	entries, err := os.ReadDir(s.dir)
	if err != nil {
		return nil, err
	}
	sort.Slice(entries, func(i, j int) bool { return entries[i].Name() < entries[j].Name() })
	result := make([]Pending, 0, limit)
	for _, entry := range entries {
		if entry.IsDir() || !strings.HasSuffix(entry.Name(), ".json") {
			continue
		}
		b, err := os.ReadFile(filepath.Join(s.dir, entry.Name()))
		if err != nil {
			return nil, err
		}
		var event Event
		if err := json.Unmarshal(b, &event); err != nil {
			return nil, fmt.Errorf("decode queued event %s: %w", entry.Name(), err)
		}
		result = append(result, Pending{Path: filepath.Join(s.dir, entry.Name()), Event: event})
		if len(result) == limit {
			break
		}
	}
	return result, nil
}

func (s *Spool) Remove(items []Pending) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	for _, item := range items {
		if err := os.Remove(item.Path); err != nil && !os.IsNotExist(err) {
			return err
		}
	}
	return nil
}

func newID() string {
	b := make([]byte, 16)
	if _, err := rand.Read(b); err != nil {
		return fmt.Sprintf("fallback-%d", time.Now().UnixNano())
	}
	return hex.EncodeToString(b)
}
