package service

import (
	"strings"
	"time"

	"github.com/open-canary-platform/canary/internal/config"
)

type fileEvent func(action string, file *entry)

// Built once from validated configuration; clients can only traverse these nodes.
type entry struct {
	name, path, content string
	modified            time.Time
	children            []*entry // nil on regular files
}

func (e *entry) dir() bool { return e.children != nil }
func (e *entry) lookup(path string) *entry {
	if path == "" || path == "/" {
		return e
	}
	for _, part := range strings.Split(strings.Trim(path, "/"), "/") {
		var next *entry
		for _, child := range e.children {
			if strings.EqualFold(child.name, part) {
				next = child
				break
			}
		}
		if next == nil {
			return nil
		}
		e = next
	}
	return e
}

func virtualTree(files []config.DecoyFile) *entry {
	root := &entry{path: "/", children: []*entry{}}
	for _, file := range files {
		at := root
		modified, err := time.Parse(time.DateOnly, file.Modified)
		if err != nil {
			modified = time.Now().UTC().Truncate(24*time.Hour).AddDate(0, 0, -7)
		}
		for _, part := range strings.Split(file.Path, "/") {
			if at.modified.Before(modified) {
				at.modified = modified
			}
			next := at.lookup(part)
			if next == nil {
				next = &entry{name: part, path: strings.TrimSuffix(at.path, "/") + "/" + part, children: []*entry{}}
				at.children = append(at.children, next)
			}
			at = next
		}
		at.modified, at.children, at.content = modified, nil, file.Content
	}
	return root
}
