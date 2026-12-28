package scanner

import (
	"bytes"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"sync"
	"syscall"
)

const (
	runDirPrefix      = "clean-ip-scanner-run-"
	runLockName       = "owner.lock"
	runLockPending    = "owner.tmp"
	runLockMagic      = "clean-ip-scanner-run v1\n"
	tempConfigPattern = "xray_cfg_*.json"
)

var tempConfigName = regexp.MustCompile(`^xray_cfg_[0-9]+\.json$`)

var (
	removeTempFile = os.Remove
	writeTempData  = func(file *os.File, data []byte) error {
		_, err := file.Write(data)
		return err
	}
)

type tempStore struct {
	mu     sync.Mutex
	dir    string
	lock   *os.File
	files  map[string]struct{}
	closed bool
}

var xrayTemp = &tempStore{files: map[string]struct{}{}}

func lockRunDir(dir string) (*os.File, error) {
	pending := filepath.Join(dir, runLockPending)
	lock, err := os.OpenFile(pending, os.O_CREATE|os.O_EXCL|os.O_RDWR, 0600)
	if err != nil {
		return nil, err
	}
	err = syscall.Flock(int(lock.Fd()), syscall.LOCK_EX|syscall.LOCK_NB)
	if err == nil {
		_, err = lock.WriteString(runLockMagic + strconv.Itoa(os.Getpid()) + "\n")
	}
	if err == nil {
		err = os.Rename(pending, filepath.Join(dir, runLockName))
	}
	if err != nil {
		lock.Close()
		os.Remove(pending)
		return nil, err
	}
	return lock, nil
}

func (s *tempStore) ensureDirLocked() error {
	if s.dir != "" {
		if _, err := os.Lstat(s.dir); !errors.Is(err, fs.ErrNotExist) {
			return err
		}
		if s.lock != nil {
			s.lock.Close()
		}
		s.dir, s.lock = "", nil
	}
	dir, err := os.MkdirTemp("", runDirPrefix+strconv.Itoa(os.Getuid())+"-*")
	if err != nil {
		return err
	}
	if err := os.Chmod(dir, 0700); err != nil {
		os.Remove(dir)
		return err
	}
	lock, err := lockRunDir(dir)
	if err != nil {
		lock = nil
	}
	s.dir, s.lock = dir, lock
	return nil
}

func (s *tempStore) create(data []byte) (string, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.closed {
		return "", errors.New("the scanner is shutting down")
	}
	if err := s.ensureDirLocked(); err != nil {
		return "", fmt.Errorf("failed to create temp directory: %w", err)
	}
	file, err := os.CreateTemp(s.dir, tempConfigPattern)
	if err != nil {
		return "", fmt.Errorf("failed to create temp file: %w", err)
	}
	path := file.Name()
	s.files[path] = struct{}{}
	err = writeTempData(file, data)
	if closeErr := file.Close(); err == nil {
		err = closeErr
	}
	if err != nil {
		return "", errors.Join(fmt.Errorf("failed to write temp config: %w", err), s.removeLocked(path))
	}
	return path, nil
}

func (s *tempStore) removeLocked(path string) error {
	if _, registered := s.files[path]; !registered {
		return nil
	}
	if err := removeTempFile(path); err != nil && !errors.Is(err, fs.ErrNotExist) {
		return err
	}
	delete(s.files, path)
	return nil
}

func (s *tempStore) remove(path string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.removeLocked(path)
}

func (s *tempStore) close(final bool) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if final {
		s.closed = true
	}
	var result error
	for path := range s.files {
		result = errors.Join(result, s.removeLocked(path))
	}
	if len(s.files) > 0 || s.dir == "" {
		return result
	}
	if s.lock != nil {
		os.Remove(filepath.Join(s.dir, runLockName))
		s.lock.Close()
	}
	os.Remove(s.dir)
	s.dir, s.lock = "", nil
	return result
}

func createXrayTempConfig(data []byte) (string, error) {
	return xrayTemp.create(data)
}

func removeXrayTempConfig(path string) error {
	return xrayTemp.remove(path)
}

func CloseXrayTemp() error {
	return xrayTemp.close(false)
}

func privateAndOwned(info os.FileInfo) bool {
	stat, ok := info.Sys().(*syscall.Stat_t)
	return ok && int(stat.Uid) == os.Getuid() && info.Mode().Perm()&0077 == 0
}

func removeStaleRunDir(dir string) bool {
	info, err := os.Lstat(dir)
	if err != nil || !info.IsDir() || !privateAndOwned(info) {
		return false
	}
	lockPath := filepath.Join(dir, runLockName)
	lock, err := os.OpenFile(lockPath, os.O_RDWR|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0)
	if err != nil {
		return false
	}
	defer lock.Close()
	opened, err := lock.Stat()
	if err != nil || !opened.Mode().IsRegular() || !privateAndOwned(opened) {
		return false
	}
	if syscall.Flock(int(lock.Fd()), syscall.LOCK_EX|syscall.LOCK_NB) != nil {
		return false
	}
	current, err := os.Lstat(lockPath)
	if err != nil || !os.SameFile(opened, current) {
		return false
	}
	content, err := io.ReadAll(io.LimitReader(lock, 128))
	if err != nil || !bytes.HasPrefix(content, []byte(runLockMagic)) {
		return false
	}
	entries, err := os.ReadDir(dir)
	if err != nil {
		return false
	}
	var configs []string
	for _, entry := range entries {
		if entry.Name() == runLockName {
			continue
		}
		file, err := entry.Info()
		if err != nil || !tempConfigName.MatchString(entry.Name()) || !file.Mode().IsRegular() || !privateAndOwned(file) {
			return false
		}
		configs = append(configs, filepath.Join(dir, entry.Name()))
	}
	for _, path := range configs {
		if err := os.Remove(path); err != nil && !errors.Is(err, fs.ErrNotExist) {
			return false
		}
	}
	if err := os.Remove(lockPath); err != nil {
		return false
	}
	return os.Remove(dir) == nil
}

func CleanupStaleXrayTemp() int {
	root := os.TempDir()
	entries, err := os.ReadDir(root)
	if err != nil {
		return 0
	}
	name := regexp.MustCompile("^" + regexp.QuoteMeta(runDirPrefix+strconv.Itoa(os.Getuid())+"-") + "[0-9]+$")
	removed := 0
	for _, entry := range entries {
		if entry.IsDir() && name.MatchString(entry.Name()) && removeStaleRunDir(filepath.Join(root, entry.Name())) {
			removed++
		}
	}
	return removed
}