package scanner

import (
	"bufio"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"testing"
	"time"
)

func freshTempStore(t *testing.T) string {
	t.Helper()
	root := t.TempDir()
	t.Setenv("TMPDIR", root)
	previous := xrayTemp
	xrayTemp = &tempStore{files: map[string]struct{}{}}
	t.Cleanup(func() {
		xrayTemp.close(false)
		xrayTemp = previous
	})
	return root
}

func exists(path string) bool {
	_, err := os.Lstat(path)
	return err == nil
}

func registered() int {
	xrayTemp.mu.Lock()
	defer xrayTemp.mu.Unlock()
	return len(xrayTemp.files)
}

func mustConfig(t *testing.T) string {
	t.Helper()
	path, err := createXrayTempConfig([]byte("{}"))
	if err != nil {
		t.Fatal(err)
	}
	return path
}

func mode(t *testing.T, path string) os.FileMode {
	t.Helper()
	info, err := os.Lstat(path)
	if err != nil {
		t.Fatal(err)
	}
	return info.Mode().Perm()
}

func TestTempConfigCreateAndRemove(t *testing.T) {
	root := freshTempStore(t)
	path := mustConfig(t)
	dir := filepath.Dir(path)
	if filepath.Dir(dir) != root || mode(t, dir) != 0700 || mode(t, path) != 0600 || registered() != 1 {
		t.Fatalf("unexpected layout: %s registered %d", path, registered())
	}
	if err := removeXrayTempConfig(path); err != nil || exists(path) || registered() != 0 {
		t.Fatalf("remove failed: %v registered %d", err, registered())
	}
	if err := removeXrayTempConfig(path); err != nil {
		t.Fatal(err)
	}
	if err := CloseXrayTemp(); err != nil || exists(dir) {
		t.Fatalf("run directory was left: %v", err)
	}
}

func TestTempRegistryDoesNotGrow(t *testing.T) {
	freshTempStore(t)
	for i := 0; i < 2000; i++ {
		if err := removeXrayTempConfig(mustConfig(t)); err != nil {
			t.Fatal(err)
		}
		if registered() != 0 {
			t.Fatalf("registry grew to %d", registered())
		}
	}
	entries, err := os.ReadDir(xrayTemp.dir)
	if err != nil || len(entries) != 1 || entries[0].Name() != runLockName {
		t.Fatalf("unexpected entries %v err %v", entries, err)
	}
}

func TestTempRemoveMissingAndFailing(t *testing.T) {
	freshTempStore(t)
	missing := mustConfig(t)
	os.Remove(missing)
	if err := removeXrayTempConfig(missing); err != nil || registered() != 0 {
		t.Fatalf("missing file stayed registered: %v", err)
	}

	stuck := mustConfig(t)
	old := removeTempFile
	t.Cleanup(func() { removeTempFile = old })
	removeTempFile = func(string) error { return syscall.EBUSY }
	if err := removeXrayTempConfig(stuck); !errors.Is(err, syscall.EBUSY) || registered() != 1 {
		t.Fatalf("failed removal was dropped: %v registered %d", err, registered())
	}
	if err := CloseXrayTemp(); err == nil || !exists(stuck) || registered() != 1 {
		t.Fatalf("close hid the failure: %v", err)
	}
	removeTempFile = old
	if err := CloseXrayTemp(); err != nil || exists(stuck) || registered() != 0 {
		t.Fatalf("retry failed: %v", err)
	}
}

func TestTempWriteAndCreateFailures(t *testing.T) {
	root := freshTempStore(t)
	old := writeTempData
	t.Cleanup(func() { writeTempData = old })
	writeTempData = func(*os.File, []byte) error { return syscall.ENOSPC }
	if _, err := createXrayTempConfig([]byte("{}")); !errors.Is(err, syscall.ENOSPC) || registered() != 0 {
		t.Fatalf("write failure: %v registered %d", err, registered())
	}
	entries, _ := os.ReadDir(xrayTemp.dir)
	if len(entries) != 1 {
		t.Fatalf("partial config left behind: %v", entries)
	}
	writeTempData = old
	CloseXrayTemp()
	t.Setenv("TMPDIR", filepath.Join(root, "missing"))
	if _, err := createXrayTempConfig([]byte("{}")); err == nil || registered() != 0 {
		t.Fatalf("create failure was not reported: %v", err)
	}
}

func TestTempConcurrentRemove(t *testing.T) {
	freshTempStore(t)
	for round := 0; round < 50; round++ {
		path := mustConfig(t)
		var wg sync.WaitGroup
		for i := 0; i < 8; i++ {
			wg.Add(1)
			go func() {
				defer wg.Done()
				if err := removeXrayTempConfig(path); err != nil {
					t.Error(err)
				}
			}()
		}
		wg.Wait()
		if exists(path) || registered() != 0 {
			t.Fatal("concurrent removal left state behind")
		}
	}
}

func TestTempShutdownWhileCreating(t *testing.T) {
	root := freshTempStore(t)
	var wg sync.WaitGroup
	for i := 0; i < 8; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for {
				if _, err := createXrayTempConfig([]byte("{}")); err != nil {
					return
				}
			}
		}()
	}
	time.Sleep(20 * time.Millisecond)
	if err := xrayTemp.close(true); err != nil {
		t.Fatal(err)
	}
	wg.Wait()
	entries, err := os.ReadDir(root)
	if err != nil || len(entries) != 0 || registered() != 0 {
		t.Fatalf("left after shutdown: %v registered %d", entries, registered())
	}
}

func TestTempHolderProcess(t *testing.T) {
	if os.Getenv("CIS_TEMP_HOLDER") != "1" {
		return
	}
	CleanupStaleXrayTemp()
	path, err := createXrayTempConfig([]byte(`{"id":"secret"}`))
	if err != nil {
		os.Exit(2)
	}
	fmt.Println("HOLDING " + path)
	time.Sleep(time.Minute)
}

func startHolder(t *testing.T, root string) (*exec.Cmd, string) {
	t.Helper()
	cmd := exec.Command(os.Args[0], "-test.run=^TestTempHolderProcess$")
	cmd.Env = append(os.Environ(), "CIS_TEMP_HOLDER=1", "TMPDIR="+root)
	out, err := cmd.StdoutPipe()
	if err != nil {
		t.Fatal(err)
	}
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		cmd.Process.Kill()
		cmd.Wait()
	})
	scan := bufio.NewScanner(out)
	for scan.Scan() {
		if path, ok := strings.CutPrefix(scan.Text(), "HOLDING "); ok {
			return cmd, path
		}
	}
	t.Fatal("holder did not start")
	return nil, ""
}

func TestCleanupKeepsActiveRunsAndRemovesKilledOnes(t *testing.T) {
	root := freshTempStore(t)
	first, firstConfig := startHolder(t, root)
	_, secondConfig := startHolder(t, root)
	own := mustConfig(t)

	if removed := CleanupStaleXrayTemp(); removed != 0 {
		t.Fatalf("removed %d active runs", removed)
	}
	for _, path := range []string{firstConfig, secondConfig, own} {
		if !exists(path) {
			t.Fatalf("active config removed: %s", path)
		}
	}

	first.Process.Kill()
	first.Wait()
	if !exists(firstConfig) {
		t.Fatal("killed run should have left its config")
	}
	if removed := CleanupStaleXrayTemp(); removed != 1 {
		t.Fatalf("removed %d, want 1", removed)
	}
	if exists(firstConfig) || exists(filepath.Dir(firstConfig)) || !exists(secondConfig) || !exists(own) {
		t.Fatal("wrong directory was cleaned")
	}
}

func staleRun(t *testing.T, root string) (string, string) {
	t.Helper()
	dir := filepath.Join(root, runDirPrefix+strconv.Itoa(os.Getuid())+"-12345")
	config := filepath.Join(dir, "xray_cfg_1.json")
	if err := os.Mkdir(dir, 0700); err != nil {
		t.Fatal(err)
	}
	for path, content := range map[string]string{config: "{}", filepath.Join(dir, runLockName): runLockMagic + "1\n"} {
		if err := os.WriteFile(path, []byte(content), 0600); err != nil {
			t.Fatal(err)
		}
	}
	return dir, config
}

func TestCleanupRemovesDeadRun(t *testing.T) {
	root := freshTempStore(t)
	dir, _ := staleRun(t, root)
	if removed := CleanupStaleXrayTemp(); removed != 1 || exists(dir) {
		t.Fatalf("stale run was kept, removed %d", removed)
	}
}

func TestCleanupLeavesAnythingDoubtful(t *testing.T) {
	cases := map[string]func(t *testing.T, root, dir, config string){
		"wrong magic": func(t *testing.T, _, dir, _ string) {
			os.WriteFile(filepath.Join(dir, runLockName), []byte("something else\n"), 0600)
		},
		"no lock file": func(t *testing.T, _, dir, _ string) { os.Remove(filepath.Join(dir, runLockName)) },
		"unknown file": func(t *testing.T, _, dir, _ string) { os.WriteFile(filepath.Join(dir, "notes.txt"), nil, 0600) },
		"subdirectory": func(t *testing.T, _, dir, _ string) { os.Mkdir(filepath.Join(dir, "xray_cfg_2.json"), 0700) },
		"symlink config": func(t *testing.T, root, dir, _ string) {
			os.Symlink(filepath.Join(root, "target"), filepath.Join(dir, "xray_cfg_3.json"))
		},
		"symlink lock": func(t *testing.T, root, dir, _ string) {
			other := filepath.Join(root, "lock-target")
			os.WriteFile(other, []byte(runLockMagic), 0600)
			os.Remove(filepath.Join(dir, runLockName))
			os.Symlink(other, filepath.Join(dir, runLockName))
		},
		"readable directory": func(t *testing.T, _, dir, _ string) { os.Chmod(dir, 0755) },
		"readable config":    func(t *testing.T, _, _, config string) { os.Chmod(config, 0644) },
		"writable lock": func(t *testing.T, _, dir, _ string) {
			os.Chmod(filepath.Join(dir, runLockName), 0666)
		},
	}
	for name, spoil := range cases {
		t.Run(name, func(t *testing.T) {
			root := freshTempStore(t)
			dir, config := staleRun(t, root)
			spoil(t, root, dir, config)
			if removed := CleanupStaleXrayTemp(); removed != 0 || !exists(config) {
				t.Fatalf("doubtful directory was cleaned, removed %d", removed)
			}
		})
	}
}

func TestCleanupIgnoresForeignNames(t *testing.T) {
	root := freshTempStore(t)
	keep := []string{
		filepath.Join(root, "xray_cfg_999.json"),
		filepath.Join(root, "other-app", "xray_cfg_1.json"),
		filepath.Join(root, runDirPrefix+strconv.Itoa(os.Getuid()+1)+"-1", "xray_cfg_1.json"),
		filepath.Join(root, runDirPrefix+"abc", "xray_cfg_1.json"),
	}
	for _, path := range keep {
		os.MkdirAll(filepath.Dir(path), 0700)
		os.WriteFile(path, []byte("{}"), 0600)
		if filepath.Dir(path) != root {
			os.WriteFile(filepath.Join(filepath.Dir(path), runLockName), []byte(runLockMagic), 0600)
		}
	}
	if removed := CleanupStaleXrayTemp(); removed != 0 {
		t.Fatalf("removed %d", removed)
	}
	for _, path := range keep {
		if !exists(path) {
			t.Fatalf("%s was removed", path)
		}
	}
}

func TestCleanupLeavesAnotherUsersDirectory(t *testing.T) {
	root := freshTempStore(t)
	dir, config := staleRun(t, root)
	if err := os.Chown(dir, 65534, 65534); err != nil {
		t.Skip("changing ownership needs root")
	}
	if removed := CleanupStaleXrayTemp(); removed != 0 || !exists(config) {
		t.Fatalf("another user's directory was cleaned, removed %d", removed)
	}
}