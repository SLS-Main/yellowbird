// Package storage provides private, crash-safe agent state files.
package storage

import (
	"crypto/sha256"
	"fmt"
	"os"
	"path/filepath"
)

// Scope isolates pending data by destination, without exposing URLs in paths.
func Scope(parent, identity, endpoint string) string {
	key := sha256.Sum256([]byte(identity + "\x00" + endpoint))
	return filepath.Join(parent, fmt.Sprintf("%x", key[:16]))
}

// Write publishes a synced file by same-directory rename. Incomplete writes
// never use a name ending in .json, so queue readers cannot pick them up.
func Write(path string, data []byte) error {
	dir := filepath.Dir(path)
	f, err := os.CreateTemp(dir, ".pending-*")
	if err != nil {
		return err
	}
	defer os.Remove(f.Name())
	if _, err = f.Write(data); err == nil {
		err = f.Sync()
	}
	if closeErr := f.Close(); err == nil {
		err = closeErr
	}
	if err != nil {
		return err
	}
	if err := os.Rename(f.Name(), path); err != nil {
		return err
	}
	d, err := os.Open(dir)
	if err != nil {
		return err
	}
	defer d.Close()
	return d.Sync()
}
