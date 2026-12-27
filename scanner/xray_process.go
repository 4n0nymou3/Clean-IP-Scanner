package scanner

import (
	"bytes"
	"errors"
	"io"
	"os"
	"os/exec"
	"runtime"
	"sync"
	"syscall"
	"time"
)

var xrayStopGrace = time.Second

type xrayProcess struct {
	cmd        *exec.Cmd
	configPath string
	exited     chan struct{}
}

var (
	xrayProcessMu    sync.Mutex
	xrayProcesses    = map[*xrayProcess]struct{}{}
	xrayShuttingDown bool
	xrayTempConfigs  = map[string]struct{}{}
)

func rememberTempConfig(path string) {
	xrayProcessMu.Lock()
	defer xrayProcessMu.Unlock()
	xrayTempConfigs[path] = struct{}{}
}

type lockedBuffer struct {
	mu  sync.Mutex
	buf bytes.Buffer
}

func (b *lockedBuffer) Write(p []byte) (int, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.Write(p)
}

func (b *lockedBuffer) String() string {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.String()
}

func startXrayProcess(binary, configPath string, stdout, stderr io.Writer) (*xrayProcess, error) {
	cmd := exec.Command(binary, "run", "-c", configPath)
	cmd.SysProcAttr = xraySysProcAttr()
	cmd.Stdout = stdout
	cmd.Stderr = stderr
	cmd.WaitDelay = 2 * time.Second
	p := &xrayProcess{cmd: cmd, configPath: configPath, exited: make(chan struct{})}
	started := make(chan error, 1)
	go func() {
		runtime.LockOSThread()
		defer runtime.UnlockOSThread()

		xrayProcessMu.Lock()
		if xrayShuttingDown {
			xrayProcessMu.Unlock()
			started <- errors.New("the scanner is shutting down")
			return
		}
		err := cmd.Start()
		if err == nil {
			xrayProcesses[p] = struct{}{}
			xrayTempConfigs[configPath] = struct{}{}
		}
		xrayProcessMu.Unlock()
		started <- err
		if err != nil {
			return
		}

		cmd.Wait()
		xrayProcessMu.Lock()
		delete(xrayProcesses, p)
		xrayProcessMu.Unlock()
		close(p.exited)
	}()
	if err := <-started; err != nil {
		return nil, err
	}
	return p, nil
}

func (p *xrayProcess) signal(sig syscall.Signal) {
	select {
	case <-p.exited:
	default:
		syscall.Kill(-p.cmd.Process.Pid, sig)
	}
}

func (p *xrayProcess) stop() {
	p.signal(syscall.SIGTERM)
	timer := time.NewTimer(xrayStopGrace)
	defer timer.Stop()
	select {
	case <-p.exited:
		return
	case <-timer.C:
	}
	p.signal(syscall.SIGKILL)
	<-p.exited
}

func ShutdownXray() {
	xrayProcessMu.Lock()
	xrayShuttingDown = true
	running := make([]*xrayProcess, 0, len(xrayProcesses))
	for p := range xrayProcesses {
		running = append(running, p)
	}
	configs := make([]string, 0, len(xrayTempConfigs))
	for path := range xrayTempConfigs {
		configs = append(configs, path)
	}
	xrayProcessMu.Unlock()

	var wg sync.WaitGroup
	for _, p := range running {
		wg.Add(1)
		go func(p *xrayProcess) {
			defer wg.Done()
			p.stop()
		}(p)
	}
	wg.Wait()
	for _, path := range configs {
		os.Remove(path)
	}
}