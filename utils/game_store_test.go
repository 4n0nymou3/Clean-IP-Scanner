package utils

import (
	"errors"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"testing"

	"github.com/4n0nymou3/Clean-IP-Scanner/scanner"
)

type faultFile struct {
	stagedFile
	writeErr, syncErr, closeErr, chmodErr error
}

func (f faultFile) Write(p []byte) (int, error) {
	if f.writeErr != nil {
		f.stagedFile.Write(p[:len(p)/2])
		return len(p) / 2, f.writeErr
	}
	return f.stagedFile.Write(p)
}

func (f faultFile) Chmod(m os.FileMode) error {
	if f.chmodErr != nil {
		return f.chmodErr
	}
	return f.stagedFile.Chmod(m)
}

func (f faultFile) Sync() error {
	if f.syncErr != nil {
		return f.syncErr
	}
	return f.stagedFile.Sync()
}

func (f faultFile) Close() error {
	err := f.stagedFile.Close()
	if f.closeErr != nil {
		return f.closeErr
	}
	return err
}

type faults struct {
	create  func(n int, pattern string) error
	file    func(n int, f *faultFile)
	rename  func(from, to string) error
	remove  func(path string) error
	created int
}

func inject(t *testing.T, plan *faults) {
	t.Helper()
	real := gameFiles
	t.Cleanup(func() { gameFiles = real })
	gameFiles.createTemp = func(dir, pattern string) (stagedFile, error) {
		plan.created++
		if plan.create != nil {
			if err := plan.create(plan.created, pattern); err != nil {
				return nil, err
			}
		}
		file, err := real.createTemp(dir, pattern)
		if err != nil {
			return nil, err
		}
		wrapped := faultFile{stagedFile: file}
		if plan.file != nil {
			plan.file(plan.created, &wrapped)
		}
		return wrapped, nil
	}
	gameFiles.rename = func(from, to string) error {
		if plan.rename != nil {
			if err := plan.rename(from, to); err != nil {
				return err
			}
		}
		return real.rename(from, to)
	}
	gameFiles.remove = func(path string) error {
		if plan.remove != nil {
			if err := plan.remove(path); err != nil {
				return err
			}
		}
		return real.remove(path)
	}
}

const (
	oldReport = "# Status: interrupted\nold report\n"
	oldList   = "# Scan status: interrupted\nold list\n"
)

func storePaths(t *testing.T, withOld bool) (string, string, string) {
	t.Helper()
	dir := t.TempDir()
	report, list := filepath.Join(dir, GameReportFile), filepath.Join(dir, GameListFile)
	if withOld {
		os.WriteFile(report, []byte(oldReport), 0644)
		os.WriteFile(list, []byte(oldList), 0644)
	}
	return dir, report, list
}

func save(report, list string) error {
	return SaveGameResults(scanner.GameReport{}, GameStatus{State: "completed"}, report, list, false)
}

func content(path string) string {
	data, err := os.ReadFile(path)
	if err != nil {
		return ""
	}
	return string(data)
}

func leftovers(t *testing.T, dir string) []string {
	t.Helper()
	entries, err := os.ReadDir(dir)
	if err != nil {
		t.Fatal(err)
	}
	var extra []string
	for _, e := range entries {
		if e.Name() != GameReportFile && e.Name() != GameListFile {
			extra = append(extra, e.Name())
		}
	}
	return extra
}

func TestSaveGameResultsSuccess(t *testing.T) {
	for name, withOld := range map[string]bool{"first save": false, "replace": true} {
		dir, report, list := storePaths(t, withOld)
		if err := save(report, list); err != nil {
			t.Fatal(err)
		}
		if !strings.Contains(content(report), "# Status: completed") || !strings.Contains(content(list), "# Scan status: completed") {
			t.Fatalf("%s: new content missing", name)
		}
		info, err := os.Stat(report)
		if err != nil || info.Mode().Perm() != 0644 {
			t.Fatalf("%s: mode %v", name, info.Mode())
		}
		if extra := leftovers(t, dir); extra != nil {
			t.Fatalf("%s: leftovers %v", name, extra)
		}
	}
}

func TestSaveGameResultsFailuresKeepBothOldFiles(t *testing.T) {
	createAt := func(at int) *faults {
		return &faults{create: func(n int, _ string) error {
			if n == at {
				return syscall.EACCES
			}
			return nil
		}}
	}
	fileAt := func(at int, set func(*faultFile)) *faults {
		return &faults{file: func(n int, f *faultFile) {
			if n == at {
				set(f)
			}
		}}
	}
	renameTo := func(name string) *faults {
		return &faults{rename: func(_, to string) error {
			if filepath.Base(to) == name {
				return syscall.EIO
			}
			return nil
		}}
	}
	cases := map[string]*faults{
		"create first":  createAt(1),
		"create backup": createAt(2),
		"create second": createAt(3),
		"write first":   fileAt(1, func(f *faultFile) { f.writeErr = syscall.ENOSPC }),
		"write second":  fileAt(3, func(f *faultFile) { f.writeErr = syscall.ENOSPC }),
		"sync":          fileAt(3, func(f *faultFile) { f.syncErr = syscall.EIO }),
		"close":         fileAt(3, func(f *faultFile) { f.closeErr = syscall.EIO }),
		"chmod":         fileAt(1, func(f *faultFile) { f.chmodErr = syscall.EPERM }),
		"rename first":  renameTo(GameReportFile),
		"rename second": renameTo(GameListFile),
	}
	for name, plan := range cases {
		t.Run(name, func(t *testing.T) {
			dir, report, list := storePaths(t, true)
			inject(t, plan)
			err := save(report, list)
			if err == nil || errors.Is(err, ErrGameRollback) {
				t.Fatalf("unexpected error: %v", err)
			}
			if content(report) != oldReport || content(list) != oldList {
				t.Fatalf("old files changed:\n%s\n%s", content(report), content(list))
			}
			if extra := leftovers(t, dir); extra != nil {
				t.Fatalf("leftovers %v", extra)
			}
		})
	}
}

func TestSaveGameResultsSecondRenameFailsOnFirstSave(t *testing.T) {
	dir, report, list := storePaths(t, false)
	inject(t, &faults{rename: func(_, to string) error {
		if to == list {
			return syscall.EIO
		}
		return nil
	}})
	if err := save(report, list); err == nil {
		t.Fatal("expected an error")
	}
	if content(report) != "" || content(list) != "" || leftovers(t, dir) != nil {
		t.Fatalf("a report survived: %q %v", content(report), leftovers(t, dir))
	}
}

func TestSaveGameResultsRollbackFailure(t *testing.T) {
	for name, withOld := range map[string]bool{"with old files": true, "first save": false} {
		t.Run(name, func(t *testing.T) {
			dir, report, list := storePaths(t, withOld)
			reportRenames := 0
			inject(t, &faults{
				rename: func(_, to string) error {
					if to == list {
						return syscall.EIO
					}
					if to == report {
						reportRenames++
						if reportRenames > 1 {
							return syscall.EROFS
						}
					}
					return nil
				},
				remove: func(path string) error {
					if !withOld && path == report {
						return syscall.EROFS
					}
					return nil
				},
			})
			err := save(report, list)
			if !errors.Is(err, ErrGameRollback) || !errors.Is(err, syscall.EIO) || !errors.Is(err, syscall.EROFS) {
				t.Fatalf("rollback failure hidden: %v", err)
			}
			if !withOld {
				return
			}
			if strings.Contains(content(report), "completed") || content(list) != oldList {
				t.Fatalf("misleading files remain: %q", content(report))
			}
			extra := leftovers(t, dir)
			if len(extra) != 1 || content(filepath.Join(dir, extra[0])) != oldReport || !strings.Contains(err.Error(), extra[0]) {
				t.Fatalf("backup not kept or not named: %v %v", extra, err)
			}
		})
	}
}

func TestSaveGameResultsReportsCleanupFailure(t *testing.T) {
	_, report, list := storePaths(t, true)
	inject(t, &faults{remove: func(path string) error {
		if strings.Contains(path, ".tmp-") {
			return syscall.EBUSY
		}
		return nil
	}})
	err := save(report, list)
	var cleanup *GameCleanupError
	if !errors.As(err, &cleanup) || !errors.Is(err, syscall.EBUSY) || errors.Is(err, ErrGameRollback) {
		t.Fatalf("cleanup failure hidden or misreported: %v", err)
	}
	if len(cleanup.Paths) != 2 || !exists(cleanup.Paths[0]) || !exists(cleanup.Paths[1]) {
		t.Fatalf("remaining backups not reported: %v", cleanup.Paths)
	}
	if !strings.Contains(content(report), "completed") || !strings.Contains(content(list), "completed") {
		t.Fatal("new files were rolled back")
	}
}

func exists(path string) bool {
	_, err := os.Stat(path)
	return err == nil
}

func TestCommitFailureWithCleanupFailureIsNotACleanupWarning(t *testing.T) {
	_, report, list := storePaths(t, true)
	inject(t, &faults{
		rename: func(_, to string) error {
			if to == list {
				return syscall.EIO
			}
			return nil
		},
		remove: func(path string) error {
			if strings.Contains(path, ".tmp-") {
				return syscall.EBUSY
			}
			return nil
		},
	})
	err := save(report, list)
	var cleanup *GameCleanupError
	if errors.As(err, &cleanup) || !errors.Is(err, syscall.EIO) || !errors.Is(err, syscall.EBUSY) {
		t.Fatalf("failed commit misreported: %v", err)
	}
	if content(report) != oldReport || content(list) != oldList {
		t.Fatal("old files were not preserved")
	}
}