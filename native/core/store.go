package core

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"regexp"
	"sync"
	"syscall"
	"time"
)

var levelName = regexp.MustCompile(`^[a-z][a-z0-9-]{1,50}$`)

type Limit struct {
	Default int `json:"default"`
	Maximum int `json:"maximum"`
}

type Settings struct {
	UID    int              `json:"uid"`
	Live   bool             `json:"live"`
	Levels map[string]Limit `json:"levels"`
}

func (l Limit) Minutes(asked *int) (int, bool) {
	n := l.Default
	if asked != nil {
		n = *asked
	}
	return n, n >= 1 && n <= l.Maximum
}

type Store struct {
	dir   string
	owner int
	mu    sync.Mutex
}

func OpenStore(dir string, owner int) (*Store, error) {
	s := &Store{dir: dir, owner: owner}
	if err := s.trusted(dir, true); err != nil {
		return nil, err
	}
	return s, nil
}

func (s *Store) trusted(path string, dir bool) error {
	info, err := os.Lstat(path)
	if err != nil {
		return err
	}
	stat, ok := info.Sys().(*syscall.Stat_t)
	if !ok || int(stat.Uid) != s.owner || info.Mode().Perm()&0o077 != 0 || info.IsDir() != dir || !dir && !info.Mode().IsRegular() {
		return fmt.Errorf("%s must be private and belong to user %d", path, s.owner)
	}
	return nil
}

func (s *Store) Path(name string) string { return filepath.Join(s.dir, name) }

func (s *Store) Read(name string) ([]byte, error) {
	if err := s.trusted(s.dir, true); err != nil {
		return nil, err
	}
	if err := s.trusted(s.Path(name), false); err != nil {
		return nil, err
	}
	return os.ReadFile(s.Path(name))
}

func (s *Store) Write(name string, data []byte) error {
	if err := s.trusted(s.dir, true); err != nil {
		return err
	}
	f, err := os.CreateTemp(s.dir, ".new-*")
	if err != nil {
		return err
	}
	defer os.Remove(f.Name())
	_, err = f.Write(data)
	err = errors.Join(err, f.Sync(), f.Close())
	if err != nil {
		return err
	}
	return os.Rename(f.Name(), s.Path(name))
}

func (s *Store) Remove(name string) error { return os.Remove(s.Path(name)) }

func Decode(data []byte, out any) error {
	d := json.NewDecoder(bytes.NewReader(data))
	d.DisallowUnknownFields()
	if err := d.Decode(out); err != nil {
		return err
	}
	if _, err := d.Token(); err != io.EOF {
		return errors.New("trailing data")
	}
	return nil
}

func (s *Store) Settings() (Settings, error) {
	var out Settings
	data, err := s.Read("settings.json")
	if err != nil {
		return out, err
	}
	if err := Decode(data, &out); err != nil {
		return out, err
	}
	if out.UID < 500 || len(out.Levels) == 0 {
		return out, errors.New("invalid settings")
	}
	for name, l := range out.Levels {
		if !levelName.MatchString(name) || l.Default < 1 || l.Default > l.Maximum || l.Maximum > 60 {
			return out, errors.New("invalid settings")
		}
	}
	return out, nil
}

func (s *Store) SaveSettings(v Settings) error {
	data, err := json.MarshalIndent(v, "", "  ")
	if err != nil {
		return err
	}
	return s.Write("settings.json", append(data, '\n'))
}

type Row map[string]any

func (s *Store) Record(event, level string, details Row) error {
	row := Row{"time": time.Now().UTC().Format(time.RFC3339Nano), "event": event, "level": level}
	for k, v := range details {
		row[k] = v
	}
	line, err := json.Marshal(row)
	if err != nil {
		return err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	f, err := os.OpenFile(s.Path("audit.jsonl"), os.O_CREATE|os.O_APPEND|os.O_WRONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0o600)
	if err != nil {
		return err
	}
	_, err = f.Write(append(line, '\n'))
	err = errors.Join(err, f.Close())
	if err != nil {
		return err
	}
	return s.trusted(s.Path("audit.jsonl"), false)
}
