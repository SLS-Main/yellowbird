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
	greeting := t.config.Greeting()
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
				notify("guest_login", nil)
				reply("230 Anonymous access granted.")
			} else {
				notify("login_denied", nil)
				reply("530 Anonymous access only.")
			}
			continue
		case "FEAT":
			notify("server_info", nil)
			reply("211-Features:\r\n EPSV\r\n MDTM\r\n SIZE\r\n UTF8\r\n MLST type*;size*;modify*;\r\n211 End")
			continue
		case "SYST":
			notify("server_info", nil)
			reply("215 UNIX Type: L8")
			continue
		case "NOOP", "OPTS":
			reply("200 OK")
			continue
		}
		if !loggedIn {
			notify("access_denied", nil)
			reply("530 Please login with USER anonymous.")
			continue
		}
		resolve := func(name string) *entry {
			if name == "" {
				return nil
			}
			if !strings.HasPrefix(name, "/") {
				name = path.Join(cwd.path, name)
			}
			return t.root.lookup(path.Clean(name))
		}
		switch cmd {
		case "TYPE", "PASS":
			reply("200 OK")
		case "PWD", "XPWD":
			notify("metadata_query", cwd)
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
				notify("transfer_failed", nil)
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
		case "LIST", "NLST", "MLSD", "MLST", "RETR", "SIZE", "MDTM", "CWD", "CDUP":
			if cmd == "CDUP" {
				arg = ".."
			}
			if cmd == "LIST" && strings.HasPrefix(arg, "-") {
				_, arg, _ = strings.Cut(arg, " ")
			}
			if arg == "" && (cmd == "LIST" || cmd == "NLST" || cmd == "MLSD" || cmd == "MLST") {
				arg = "."
			}
			file := resolve(arg)
			if file == nil {
				notify("path_missing", nil)
				reply("550 File unavailable.")
				continue
			}
			switch cmd {
			case "CWD", "CDUP":
				if !file.dir() {
					notify("access_denied", file)
					reply("550 Not a directory.")
					continue
				}
				cwd = file
				notify("directory_open", file)
				reply("250 Directory changed.")
			case "SIZE":
				if file.dir() {
					notify("access_denied", file)
					reply("550 Not a file.")
					continue
				}
				notify("metadata_query", file)
				reply(fmt.Sprintf("213 %d", len(file.content)))
			case "MDTM":
				notify("metadata_query", file)
				reply("213 " + file.modified.Format("20060102150405"))
			case "MLST":
				notify("metadata_query", file)
				reply("250-Listing\r\n " + ftpFacts(file) + " " + file.path + "\r\n250 End")
			default:
				if (cmd == "RETR") == file.dir() {
					notify("access_denied", file)
					reply("550 File unavailable.")
					continue
				}
				if cmd == "RETR" {
					notify("file_open", file)
				}
				if passive == nil {
					notify("transfer_failed", file)
					reply("425 Use PASV or EPSV first.")
					continue
				}
				reply("150 Opening data connection.")
				_ = passive.SetDeadline(time.Now().Add(4 * time.Second))
				data, err := passive.AcceptTCP()
				closeData()
				if err != nil {
					notify("transfer_failed", file)
					reply("425 Data connection failed.")
					continue
				}
				if !data.RemoteAddr().(*net.TCPAddr).IP.Equal(conn.RemoteAddr().(*net.TCPAddr).IP) {
					data.Close()
					notify("transfer_failed", file)
					reply("425 Invalid data peer.")
					continue
				}
				_ = data.SetWriteDeadline(time.Now().Add(3 * time.Second))
				body := file.content
				if file.dir() {
					body = ftpListing(file, cmd)
				}
				n, err := io.WriteString(data, body)
				closeErr := data.Close()
				if n > 0 && !file.dir() {
					notify("file_read", file)
				}
				if err != nil || closeErr != nil || n != len(body) {
					notify("transfer_failed", file)
					reply("426 Transfer aborted.")
					continue
				}
				if file.dir() {
					notify("directory_list", file)
				} else {
					notify("file_download", file)
				}
				reply("226 Transfer complete.")
			}
		default:
			switch cmd {
			case "STOR", "STOU", "APPE":
				notify("write_denied", resolve(arg))
			case "DELE", "RMD", "XRMD":
				notify("delete_denied", resolve(arg))
			case "RNFR", "RNTO":
				notify("rename_denied", resolve(arg))
			case "MKD", "XMKD":
				notify("mkdir_denied", resolve(arg))
			case "MFMT":
				_, name, _ := strings.Cut(arg, " ")
				notify("attributes_denied", resolve(name))
			case "SITE":
				op, rest, _ := strings.Cut(arg, " ")
				if strings.EqualFold(op, "CHMOD") {
					_, name, _ := strings.Cut(rest, " ")
					notify("attributes_denied", resolve(name))
				} else {
					notify("access_denied", nil)
				}
			default:
				notify("access_denied", nil)
			}
			reply("550 Permission denied.")
		}
	}
}

func ftpFacts(f *entry) string {
	kind := "file"
	if f.dir() {
		kind = "dir"
	}
	return fmt.Sprintf("type=%s;size=%d;modify=%s;", kind, len(f.content), f.modified.Format("20060102150405"))
}

func ftpListing(dir *entry, cmd string) string {
	var b strings.Builder
	for _, f := range dir.children {
		mode := "-r--r--r--"
		if f.dir() {
			mode = "dr-xr-xr-x"
		}
		switch cmd {
		case "NLST":
			fmt.Fprintf(&b, "%s\r\n", f.name)
		case "MLSD":
			fmt.Fprintf(&b, "%s %s\r\n", ftpFacts(f), f.name)
		default:
			fmt.Fprintf(&b, "%s 1 ftp ftp %8d %s %s\r\n", mode, len(f.content), f.modified.Format("Jan _2  2006"), f.name)
		}
	}
	return b.String()
}
