package config

import (
	"errors"
	"fmt"
	"regexp"
	"strings"
	"time"
)

// Path is a virtual, share-relative name. Content is always inline text.
type DecoyFile struct {
	Path     string `json:"path"`
	Content  string `json:"content"`
	Modified string `json:"modified,omitempty"`
}

type Page struct {
	Title   string `json:"title,omitempty"`
	Message string `json:"message,omitempty"`
	Status  int    `json:"status,omitempty"`
}

var (
	component    = regexp.MustCompile(`^[a-zA-Z0-9_][a-zA-Z0-9_. ()-]{0,63}$`)
	dnsLabel     = regexp.MustCompile(`^[a-zA-Z0-9]([a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?$`)
	mysqlVersion = regexp.MustCompile(`^[0-9][a-zA-Z0-9._+-]{0,62}$`)
	sqlVersion   = regexp.MustCompile(`^[0-9]{1,2}\.[0-9]{1,2}\.[0-9]{1,4}$`)
)

func validName(s string) bool {
	return component.MatchString(s) && !strings.HasSuffix(s, ".") && !strings.HasSuffix(s, " ")
}

func (s ServiceConfig) validateDecoy() error {
	if s.Share != "" && (s.Type != "smb" || !validName(s.Share) || len(s.Files) == 0) {
		return errors.New("a share name requires SMB files and a valid name")
	}
	if len(s.Files) > 16 || (len(s.Files) > 0 && s.Type != "ftp" && s.Type != "smb") {
		return errors.New("only FTP and SMB support up to 16 virtual files")
	}
	files, dirs := map[string]bool{}, map[string]bool{}
	total := 0
	for _, f := range s.Files {
		total += len(f.Content)
		if len(f.Content) > 4096 || total > 16384 || strings.ContainsRune(f.Content, 0) {
			return errors.New("invalid virtual file text or content size")
		}
		if f.Modified != "" {
			if _, err := time.Parse(time.DateOnly, f.Modified); err != nil || f.Modified < "1980-01-01" {
				return errors.New("modified must be YYYY-MM-DD from 1980 onward")
			}
		}
		parts := strings.Split(f.Path, "/")
		if len(parts) > 4 || len(f.Path) > 180 {
			return errors.New("virtual file path too long or too deep")
		}
		for i, part := range parts {
			key := strings.ToLower(strings.Join(parts[:i+1], "/"))
			if !validName(part) || files[key] || (i == len(parts)-1 && dirs[key]) {
				return fmt.Errorf("invalid or conflicting virtual file name %q", f.Path)
			}
			if i == len(parts)-1 {
				files[key] = true
			} else {
				dirs[key] = true
			}
		}
	}
	if p := s.Page; p != nil {
		if (s.Type != "http" && s.Type != "https") || len(p.Title) > 160 || len(p.Message) > 4096 || strings.ContainsRune(p.Title+p.Message, 0) {
			return errors.New("invalid web page")
		}
		switch p.Status {
		case 0, 200, 403, 404, 503:
		default:
			return errors.New("invalid web page status")
		}
	}
	if s.TLSName != "" {
		if s.Type != "https" || s.Certificate != "" || len(s.TLSName) > 253 {
			return errors.New("TLS name requires a generated HTTPS certificate")
		}
		for _, label := range strings.Split(s.TLSName, ".") {
			if !dnsLabel.MatchString(label) {
				return errors.New("invalid TLS hostname")
			}
		}
	}
	if v := s.ServerVersion; v != "" && !(s.Type == "mysql" && mysqlVersion.MatchString(v) || s.Type == "mssql" && sqlVersion.MatchString(v)) {
		return errors.New("invalid database server version")
	}
	if v := s.RDPSecurity; v != "" && (s.Type != "rdp" || v != "tls" && v != "nla") {
		return errors.New("invalid RDP security requirement")
	}
	return nil
}
