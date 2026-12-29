package service

import (
	"bufio"
	"fmt"
	"io"
	"net"
	"path"
	"strings"
	"time"
)

// Anonymous, passive-only FTP. No outbound data connections or writable paths.
func (t *tcpListener) serveFTP(conn net.Conn, notify fileEvent) {
	var passive *net.TCPListener
	closeData := func() {
		if passive != nil {
			passive.Close()
			t.mu.Lock()
			delete(t.active, passive)
			t.mu.Unlock()
			passive = nil
		}
	}
	defer closeData()
	reply := func(line string) { _, _ = io.WriteString(conn, line+"\r\n") }
	_ = conn.SetDeadline(time.Now().Add(30 * time.Second))
	greeting := strings.TrimRight(t.config.Banner, "\r\n")
	if greeting == "" {
		greeting = "220 FTP Server ready."
	}
	if !strings.HasPrefix(greeting, "220 ") {
		greeting = "220 " + greeting
	}
	reply(greeting)
	scanner := bufio.NewScanner(conn)
	scanner.Buffer(make([]byte, 1024), 1024)
	cwd := t.root
	loggedIn := false
	for i := 0; i < 256 && scanner.Scan(); i++ {
		_ = conn.SetDeadline(time.Now().Add(45 * time.Second))
		cmd, arg, _ := strings.Cut(scanner.Text(), " ")
		cmd = strings.ToUpper(cmd)
		switch cmd {
		case "QUIT":
			reply("221 Goodbye.")
			return
		case "USER":
			loggedIn = strings.EqualFold(arg, "anonymous") || strings.EqualFold(arg, "ftp")
			if loggedIn {
				reply("230 Anonymous access granted.")
			} else {
				reply("530 Anonymous access only.")
			}
			continue
		case "FEAT":
			reply("211-Features:\r\n EPSV\r\n MDTM\r\n SIZE\r\n UTF8\r\n MLST type*;size*;modify*;\r\n211 End")
			continue
		case "SYST":
			reply("215 UNIX Type: L8")
			continue
		case "NOOP", "OPTS":
			reply("200 OK")
			continue
		}
		if !loggedIn {
			reply("530 Please login with USER anonymous.")
			continue
		}
		switch cmd {
		case "TYPE", "PASS":
			reply("200 OK")
		case "PWD", "XPWD":
			reply(`257 "` + cwd.path + `" is the current directory.`)
		case "EPSV", "PASV":
			closeData()
			ip := conn.LocalAddr().(*net.TCPAddr).IP
			if cmd == "PASV" && ip.To4() == nil {
				reply("522 Use EPSV.")
				continue
			}
			ln, err := net.ListenTCP("tcp", &net.TCPAddr{IP: ip})
			if err != nil {
				reply("425 Can't open data connection.")
				continue
			}
			t.mu.Lock()
			if t.active == nil {
				t.mu.Unlock()
				ln.Close()
				return
			}
			t.active[ln] = struct{}{}
			t.mu.Unlock()
			passive = ln
			port := ln.Addr().(*net.TCPAddr).Port
			if cmd == "EPSV" {
				reply(fmt.Sprintf("229 Entering Extended Passive Mode (|||%d|)", port))
			} else {
				reply(fmt.Sprintf("227 Entering Passive Mode (%s,%d,%d)", strings.ReplaceAll(ip.String(), ".", ","), port/256, port%256))
			}
		case "LIST", "NLST", "MLSD", "RETR", "SIZE", "MDTM", "CWD", "CDUP":
			if cmd == "CDUP" {
				arg = ".."
			}
			if cmd == "LIST" && strings.HasPrefix(arg, "-") {
				_, arg, _ = strings.Cut(arg, " ")
			}
			if !strings.HasPrefix(arg, "/") {
				arg = path.Join(cwd.path, arg)
			}
			file := t.root.lookup(path.Clean(arg))
			if file == nil {
				reply("550 File unavailable.")
				continue
			}
			switch cmd {
			case "CWD", "CDUP":
				if !file.dir() {
					reply("550 Not a directory.")
					continue
				}
				cwd = file
				reply("250 Directory changed.")
			case "SIZE":
				if file.dir() {
					reply("550 Not a file.")
					continue
				}
				reply(fmt.Sprintf("213 %d", len(file.content)))
			case "MDTM":
				reply("213 " + file.modified.Format("20060102150405"))
			default:
				if (cmd == "RETR") == file.dir() {
					reply("550 File unavailable.")
					continue
				}
				if passive == nil {
					reply("425 Use PASV or EPSV first.")
					continue
				}
				reply("150 Opening data connection.")
				_ = passive.SetDeadline(time.Now().Add(4 * time.Second))
				data, err := passive.AcceptTCP()
				closeData()
				if err != nil {
					reply("425 Data connection failed.")
					continue
				}
				if !data.RemoteAddr().(*net.TCPAddr).IP.Equal(conn.RemoteAddr().(*net.TCPAddr).IP) {
					data.Close()
					reply("425 Invalid data peer.")
					continue
				}
				_ = data.SetWriteDeadline(time.Now().Add(3 * time.Second))
				action, body := "file_read", file.content
				if file.dir() {
					action, body = "directory_list", ftpListing(file, cmd)
				}
				_, err = io.WriteString(data, body)
				data.Close()
				if err != nil {
					reply("426 Transfer aborted.")
					continue
				}
				notify(action, file)
				reply("226 Transfer complete.")
			}
		default:
			reply("550 Permission denied.")
		}
	}
}

func ftpListing(dir *entry, cmd string) string {
	var b strings.Builder
	for _, f := range dir.children {
		mode, kind := "-r--r--r--", "file"
		if f.dir() {
			mode, kind = "dr-xr-xr-x", "dir"
		}
		switch cmd {
		case "NLST":
			fmt.Fprintf(&b, "%s\r\n", f.name)
		case "MLSD":
			fmt.Fprintf(&b, "type=%s;size=%d;modify=%s; %s\r\n", kind, len(f.content), f.modified.Format("20060102150405"), f.name)
		default:
			fmt.Fprintf(&b, "%s 1 ftp ftp %8d %s %s\r\n", mode, len(f.content), f.modified.Format("Jan _2  2006"), f.name)
		}
	}
	return b.String()
}
