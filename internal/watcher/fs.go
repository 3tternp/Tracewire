package watcher

import (
	"fmt"
	"io"
	"io/fs"
	"net"
	"net/url"
	"os"
	"path"
	"path/filepath"
	"strings"
	"time"

	"github.com/hirochachacha/go-smb2"
)

// FS is the minimal file-system surface the watcher needs. Paths use forward
// slashes and are relative to the watched root.
type FS interface {
	ReadDir(dir string) ([]fs.FileInfo, error)
	Open(name string) (io.ReadCloser, error)
	Remove(name string) error
	Close() error
	Describe() string
}

// ---- local directory (also covers Windows UNC paths and mounted CIFS/NFS shares) ----

type localFS struct{ root string }

func NewLocal(root string) (FS, error) {
	st, err := os.Stat(root)
	if err != nil {
		return nil, err
	}
	if !st.IsDir() {
		return nil, fmt.Errorf("%s is not a directory", root)
	}
	return &localFS{root: root}, nil
}

func (l *localFS) abs(name string) (string, error) {
	p := filepath.Join(l.root, filepath.FromSlash(name))
	rel, err := filepath.Rel(l.root, p)
	if err != nil || rel == ".." || strings.HasPrefix(rel, ".."+string(filepath.Separator)) {
		return "", fmt.Errorf("path %q escapes the watched root", name)
	}
	return p, nil
}

func (l *localFS) ReadDir(dir string) ([]fs.FileInfo, error) {
	p, err := l.abs(dir)
	if err != nil {
		return nil, err
	}
	ents, err := os.ReadDir(p)
	if err != nil {
		return nil, err
	}
	var out []fs.FileInfo
	for _, e := range ents {
		if e.Type()&fs.ModeSymlink != 0 { // never follow links out of the share
			continue
		}
		if fi, err := e.Info(); err == nil {
			out = append(out, fi)
		}
	}
	return out, nil
}

func (l *localFS) Open(name string) (io.ReadCloser, error) {
	p, err := l.abs(name)
	if err != nil {
		return nil, err
	}
	return os.Open(p)
}

func (l *localFS) Remove(name string) error {
	p, err := l.abs(name)
	if err != nil {
		return err
	}
	return os.Remove(p)
}

func (l *localFS) Close() error     { return nil }
func (l *localFS) Describe() string { return l.root }

// ---- native SMB2/3 client ----

// SMBTarget is a parsed smb:// URL.
type SMBTarget struct {
	Host, Port, Share, Dir string
	User, Domain           string
}

// ParseSMBURL accepts smb://[domain;]user@host[:port]/share[/dir]. Passwords are
// deliberately not read from the URL; supply them separately.
func ParseSMBURL(raw string) (SMBTarget, error) {
	u, err := url.Parse(raw)
	if err != nil || u.Scheme != "smb" || u.Host == "" {
		return SMBTarget{}, fmt.Errorf("expected smb://[domain;]user@host[:port]/share[/dir], got %q", raw)
	}
	if _, has := u.User.Password(); has {
		return SMBTarget{}, fmt.Errorf("do not put the password in the URL; set TRACEWIRE_SMB_PASSWORD")
	}
	t := SMBTarget{Host: u.Hostname(), Port: u.Port()}
	if t.Port == "" {
		t.Port = "445"
	}
	if u.User != nil {
		t.User = u.User.Username()
		if d, usr, ok := strings.Cut(t.User, ";"); ok {
			t.Domain, t.User = d, usr
		}
	}
	p := strings.Trim(u.Path, "/")
	share, dir, _ := strings.Cut(p, "/")
	if share == "" {
		return SMBTarget{}, fmt.Errorf("missing share name in %q", raw)
	}
	t.Share, t.Dir = share, path.Clean("/" + dir)[1:]
	return t, nil
}

type smbFS struct {
	t     SMBTarget
	sess  *smb2.Session
	share *smb2.Share
	conn  net.Conn
}

// NewSMB connects, authenticates (NTLM) and mounts the share.
func NewSMB(t SMBTarget, password string) (FS, error) {
	conn, err := net.DialTimeout("tcp", net.JoinHostPort(t.Host, t.Port), 15*time.Second)
	if err != nil {
		return nil, err
	}
	d := &smb2.Dialer{Initiator: &smb2.NTLMInitiator{User: t.User, Password: password, Domain: t.Domain}}
	sess, err := d.Dial(conn)
	if err != nil {
		conn.Close()
		return nil, fmt.Errorf("smb login: %w", err)
	}
	share, err := sess.Mount(t.Share)
	if err != nil {
		sess.Logoff()
		conn.Close()
		return nil, fmt.Errorf("mount share %q: %w", t.Share, err)
	}
	return &smbFS{t: t, sess: sess, share: share, conn: conn}, nil
}

func (s *smbFS) full(name string) string {
	p := path.Join(s.t.Dir, name)
	if p == "." {
		return ""
	}
	return strings.ReplaceAll(p, "/", `\`)
}

func (s *smbFS) ReadDir(dir string) ([]fs.FileInfo, error) { return s.share.ReadDir(s.full(dir)) }
func (s *smbFS) Open(name string) (io.ReadCloser, error)   { return s.share.Open(s.full(name)) }
func (s *smbFS) Remove(name string) error                  { return s.share.Remove(s.full(name)) }
func (s *smbFS) Describe() string {
	return "smb://" + s.t.Host + ":" + s.t.Port + "/" + s.t.Share + "/" + s.t.Dir
}
func (s *smbFS) Close() error {
	s.share.Umount()
	s.sess.Logoff()
	return s.conn.Close()
}
