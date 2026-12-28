package utils

import (
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
)

var ErrGameRollback = errors.New("previous result files could not be fully restored")

type GameCleanupError struct {
	Paths []string
	Err   error
}

func (e *GameCleanupError) Error() string {
	return fmt.Sprintf("backup cleanup failed: %v", e.Err)
}

func (e *GameCleanupError) Unwrap() error {
	return e.Err
}

var (
	GameFileRename = os.Rename
	GameFileRemove = os.Remove
)

type stagedFile interface {
	Name() string
	Write([]byte) (int, error)
	Chmod(os.FileMode) error
	Sync() error
	Close() error
}

type fileOps struct {
	createTemp func(dir, pattern string) (stagedFile, error)
	readFile   func(path string) ([]byte, error)
	rename     func(from, to string) error
	remove     func(path string) error
}

var gameFiles = fileOps{
	createTemp: func(dir, pattern string) (stagedFile, error) {
		file, err := os.CreateTemp(dir, pattern)
		if err != nil {
			return nil, err
		}
		return file, nil
	},
	readFile: os.ReadFile,
	rename:   func(from, to string) error { return GameFileRename(from, to) },
	remove:   func(path string) error { return GameFileRemove(path) },
}

type pendingFile struct {
	path    string
	data    []byte
	next    string
	backup  string
	existed bool
	keep    bool
}

func discardTemp(path string) error {
	if path == "" {
		return nil
	}
	if err := gameFiles.remove(path); err != nil && !errors.Is(err, fs.ErrNotExist) {
		return fmt.Errorf("remove %s: %w", path, err)
	}
	return nil
}

func stageFile(path string, data []byte) (string, error) {
	file, err := gameFiles.createTemp(filepath.Dir(path), "."+filepath.Base(path)+".tmp-*")
	if err != nil {
		return "", fmt.Errorf("create temporary file for %s: %w", path, err)
	}
	_, err = file.Write(data)
	if err == nil {
		err = file.Chmod(0644)
	}
	if err == nil {
		err = file.Sync()
	}
	if closeErr := file.Close(); err == nil {
		err = closeErr
	}
	if err != nil {
		return "", errors.Join(fmt.Errorf("write temporary file for %s: %w", path, err), discardTemp(file.Name()))
	}
	return file.Name(), nil
}

func (p *pendingFile) stage() error {
	next, err := stageFile(p.path, p.data)
	if err != nil {
		return err
	}
	p.next = next
	old, err := gameFiles.readFile(p.path)
	if errors.Is(err, fs.ErrNotExist) {
		return nil
	}
	if err != nil {
		return fmt.Errorf("read previous %s: %w", p.path, err)
	}
	p.existed = true
	p.backup, err = stageFile(p.path, old)
	return err
}

func (p *pendingFile) restore() error {
	if !p.existed {
		if err := discardTemp(p.path); err != nil {
			return fmt.Errorf("%w: %w", ErrGameRollback, err)
		}
		return nil
	}
	err := gameFiles.rename(p.backup, p.path)
	if err == nil {
		p.backup = ""
		return nil
	}
	p.keep = true
	problem := fmt.Errorf("%w: restore %s (previous content kept in %s): %w", ErrGameRollback, p.path, p.backup, err)
	return errors.Join(problem, discardTemp(p.path))
}

func commitFiles(files []*pendingFile) (result error) {
	committed := false
	defer func() {
		var cleanup error
		var left []string
		for _, p := range files {
			temporary := []string{p.next}
			if !p.keep {
				temporary = append(temporary, p.backup)
			}
			for _, path := range temporary {
				if err := discardTemp(path); err != nil {
					cleanup = errors.Join(cleanup, err)
					left = append(left, path)
				}
			}
		}
		switch {
		case cleanup == nil:
		case committed:
			result = &GameCleanupError{Paths: left, Err: cleanup}
		default:
			result = errors.Join(result, cleanup)
		}
	}()

	for _, p := range files {
		if err := p.stage(); err != nil {
			return err
		}
	}
	for i, p := range files {
		if err := gameFiles.rename(p.next, p.path); err != nil {
			result = fmt.Errorf("replace %s: %w", p.path, err)
			for j := i - 1; j >= 0; j-- {
				result = errors.Join(result, files[j].restore())
			}
			return result
		}
		p.next = ""
	}
	committed = true
	return nil
}

func DiscardGameResults(paths ...string) error {
	var result error
	for _, path := range paths {
		result = errors.Join(result, discardTemp(path))
	}
	return result
}