package scanner

import (
	"context"
	"io"
	"os"
	"path/filepath"
	"syscall"
	"testing"
	"time"
)

func fakeCore(t *testing.T, script string) (string, string) {
	t.Helper()
	dir := t.TempDir()
	binary := filepath.Join(dir, "core")
	if err := os.WriteFile(binary, []byte("#!/bin/sh\n"+script+"\n"), 0755); err != nil {
		t.Fatal(err)
	}
	config := filepath.Join(dir, "config.json")
	if err := os.WriteFile(config, []byte("{}"), 0600); err != nil {
		t.Fatal(err)
	}
	return binary, config
}

func gone(p *xrayProcess) bool {
	return syscall.Kill(p.cmd.Process.Pid, 0) == syscall.ESRCH
}

func runningCores() int {
	xrayProcessMu.Lock()
	defer xrayProcessMu.Unlock()
	return len(xrayProcesses)
}

func startFake(t *testing.T, script string) (*xrayProcess, string) {
	t.Helper()
	binary, config := fakeCore(t, script)
	p, err := startXrayProcess(binary, config, io.Discard, io.Discard)
	if err != nil {
		t.Fatal(err)
	}
	time.Sleep(150 * time.Millisecond)
	return p, config
}

func TestXrayProcessLifecycle(t *testing.T) {
	cooperative := "trap 'exit 0' TERM\nwhile :; do sleep 0.05; done"
	stubborn := "trap '' TERM\nwhile :; do sleep 0.05; done"

	p, _ := startFake(t, cooperative)
	start := time.Now()
	p.stop()
	if !gone(p) || time.Since(start) >= xrayStopGrace || !p.cmd.ProcessState.Exited() {
		t.Fatalf("graceful stop failed after %v: %v", time.Since(start), p.cmd.ProcessState)
	}
	p.stop()

	p, _ = startFake(t, stubborn)
	start = time.Now()
	p.stop()
	if !gone(p) || time.Since(start) < xrayStopGrace {
		t.Fatalf("stubborn core was not killed after the grace period")
	}

	p, _ = startFake(t, "exit 3")
	select {
	case <-p.exited:
	case <-time.After(3 * time.Second):
		t.Fatal("unexpected exit was not detected")
	}
	p.stop()
	if runningCores() != 0 {
		t.Fatalf("%d cores still registered", runningCores())
	}
}

func startRegisteredCore(t *testing.T, script string) (*xrayProcess, string) {
	t.Helper()
	binary, _ := fakeCore(t, script)
	config, err := createXrayTempConfig([]byte("{}"))
	if err != nil {
		t.Fatal(err)
	}
	p, err := startXrayProcess(binary, config, io.Discard, io.Discard)
	if err != nil {
		t.Fatal(err)
	}
	time.Sleep(150 * time.Millisecond)
	return p, config
}

func TestShutdownXrayStopsEveryCoreAndRemovesConfigs(t *testing.T) {
	freshTempStore(t)
	t.Cleanup(func() {
		xrayProcessMu.Lock()
		xrayShuttingDown = false
		xrayProcessMu.Unlock()
	})
	one, configOne := startRegisteredCore(t, "trap '' TERM\nwhile :; do sleep 0.05; done")
	two, configTwo := startRegisteredCore(t, "while :; do sleep 0.05; done")
	finished, err := createXrayTempConfig([]byte("{}"))
	if err != nil {
		t.Fatal(err)
	}
	runDir := xrayTemp.dir
	ShutdownXray()
	for _, p := range []*xrayProcess{one, two} {
		if !gone(p) {
			t.Fatalf("core %d survived", p.cmd.Process.Pid)
		}
	}
	for _, path := range []string{configOne, configTwo, finished, runDir} {
		if exists(path) {
			t.Fatalf("%s was not removed", path)
		}
	}
	binary, config := fakeCore(t, "sleep 5")
	if _, err := startXrayProcess(binary, config, io.Discard, io.Discard); err == nil {
		t.Fatal("a core started during shutdown")
	}
	if _, err := createXrayTempConfig([]byte("{}")); err == nil {
		t.Fatal("a config was created during shutdown")
	}
}

func TestGameProbeReportsXrayFailuresAndCancel(t *testing.T) {
	old := gameXrayBinary
	t.Cleanup(func() { gameXrayBinary = old })
	t.Chdir(t.TempDir())
	if err := os.Mkdir("config", 0755); err != nil {
		t.Fatal(err)
	}
	writeTestFile(t, xrayURLConfigPath, testVLESS)
	ping := gamePing("127.0.0.1", 443, 0)

	gameXrayBinary = filepath.Join(t.TempDir(), "missing")
	report := runGameSearch(context.Background(), []PingResult{ping}, xrayGameProbe, nil)
	if report.Complete() || len(report.Failed) != 1 {
		t.Fatalf("missing core: %+v", report)
	}

	gameXrayBinary, _ = fakeCore(t, "exit 1")
	report = runGameSearch(context.Background(), []PingResult{ping}, xrayGameProbe, nil)
	if report.Complete() || len(report.Failed) != 1 {
		t.Fatalf("exiting core: %+v", report)
	}

	gameXrayBinary, _ = fakeCore(t, "while :; do sleep 0.05; done")
	ctx, cancel := context.WithTimeout(context.Background(), 300*time.Millisecond)
	defer cancel()
	report = runGameSearch(ctx, []PingResult{ping}, xrayGameProbe, nil)
	if !report.Interrupted || len(report.NotTested) != 1 || runningCores() != 0 {
		t.Fatalf("cancel: %+v running %d", report, runningCores())
	}
}