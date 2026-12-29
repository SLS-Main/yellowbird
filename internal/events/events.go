package events

import (
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"log/slog"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"github.com/open-canary-platform/canary/internal/storage"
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
	count    int
	mu       sync.Mutex
}

func NewSpool(dir string, maxItems int) *Spool {
	return &Spool{dir: filepath.Join(dir, "events"), maxItems: maxItems, count: -1}
}

// One agent owns a queue directory. Reconcile the cached count on startup
// and during delivery, instead of sorting the whole backlog on every write.
func (s *Spool) scan() ([]os.DirEntry, error) {
	entries, err := os.ReadDir(s.dir)
	if err != nil {
		return nil, fmt.Errorf("inspect event spool: %w", err)
	}
	pending := entries[:0]
	for _, entry := range entries {
		if entry.Type().IsRegular() && !strings.HasPrefix(entry.Name(), ".") && strings.HasSuffix(entry.Name(), ".json") {
			pending = append(pending, entry)
		}
	}
	s.count = len(pending)
	return pending, nil
}

func (s *Spool) Put(event Event) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.count < 0 {
		if _, err := s.scan(); err != nil {
			return err
		}
	}
	if s.count >= s.maxItems {
		return fmt.Errorf("event spool limit of %d reached", s.maxItems)
	}
	Normalize(&event)
	if strings.ContainsAny(event.ID, `/\`) {
		return fmt.Errorf("invalid event ID")
	}
	b, err := json.Marshal(event)
	if err != nil {
		return err
	}
	name := fmt.Sprintf("%020d-%s.json", event.OccurredAt.UnixNano(), event.ID)
	if err := storage.Write(filepath.Join(s.dir, name), b); err != nil {
		s.count = -1
		return fmt.Errorf("commit event: %w", err)
	}
	s.count++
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
	if limit <= 0 {
		return nil, nil
	}
	entries, err := s.scan()
	if err != nil {
		return nil, err
	}
	result := make([]Pending, 0, min(limit, len(entries)))
	for _, entry := range entries {
		path := filepath.Join(s.dir, entry.Name())
		b, err := os.ReadFile(path)
		if err != nil {
			return nil, err
		}
		var event Event
		if err := json.Unmarshal(b, &event); err != nil || event.ID == "" {
			if err := os.Rename(path, path+".corrupt"); err != nil {
				return nil, fmt.Errorf("quarantine corrupt event: %w", err)
			}
			s.count--
			slog.Error("quarantined invalid queued event", "path", path+".corrupt")
			continue
		}
		result = append(result, Pending{Path: path, Event: event})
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
		if filepath.Dir(item.Path) != s.dir || !strings.HasSuffix(item.Path, ".json") {
			return fmt.Errorf("invalid queue path")
		}
		if err := os.Remove(item.Path); err != nil {
			s.count = -1
			if !os.IsNotExist(err) {
				return err
			}
		} else if s.count > 0 {
			s.count--
		}
	}
	return nil
}

// Quarantine retains an undeliverable event for operator inspection while
// allowing later events to proceed. Transport failures must stay retryable.
func (s *Spool) Quarantine(item Pending) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if filepath.Dir(item.Path) != s.dir || !strings.HasSuffix(item.Path, ".json") {
		return fmt.Errorf("invalid queue path")
	}
	if err := os.Rename(item.Path, item.Path+".rejected"); err != nil {
		return err
	}
	if s.count > 0 {
		s.count--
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
