package main

import (
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"os/signal"
	"sync"
	"sync/atomic"
	"syscall"
	"testing"
	"time"

	"github.com/4n0nymou3/Clean-IP-Scanner/scanner"
)

type routedSignals struct {
	ctl      *interruptController
	releases *int32
	signals  chan os.Signal
	done     chan struct{}
}

func routeRealSignals(t *testing.T) *routedSignals {
	t.Helper()
	var releases int32
	r := &routedSignals{
		releases: &releases,
		signals:  make(chan os.Signal, 8),
		done:     make(chan struct{}),
	}
	r.ctl = newInterruptController(func() { atomic.AddInt32(&releases, 1) })
	signal.Notify(r.signals, os.Interrupt, syscall.SIGTERM)
	go func() {
		r.ctl.listen(r.signals)
		close(r.done)
	}()
	t.Cleanup(func() {
		signal.Ignore(os.Interrupt, syscall.SIGTERM)
		close(r.signals)
		<-r.done
	})
	return r
}

func sendRealSignal(t *testing.T, sig syscall.Signal) {
	t.Helper()
	if err := syscall.Kill(os.Getpid(), sig); err != nil {
		t.Fatal(err)
	}
}

func waitClosed(t *testing.T, ch <-chan struct{}, what string) {
	t.Helper()
	select {
	case <-ch:
	case <-time.After(5 * time.Second):
		t.Fatalf("timed out waiting for %s", what)
	}
}

func TestRealSignalDuringActivePingScanning(t *testing.T) {
	r := routeRealSignals(t)
	sendRealSignal(t, syscall.SIGINT)
	waitClosed(t, r.ctl.pingStop(), "the ping stop channel")
	if closed(r.ctl.speedStop()) || r.ctl.currentPhase() != phasePing {
		t.Fatalf("a ping-phase signal must not touch the speed phase")
	}
	if !r.ctl.beginSpeed() {
		t.Fatalf("the transition must report the ping interrupt")
	}
	if atomic.LoadInt32(r.releases) != 0 {
		t.Fatalf("a ping interrupt must not release the signal handler")
	}
}

func TestRealSignalImmediatelyBeforePingCompletes(t *testing.T) {
	r := routeRealSignals(t)
	pingResults := []string{"a", "b", "c"}
	sendRealSignal(t, syscall.SIGINT)
	waitClosed(t, r.ctl.pingStop(), "the ping stop channel")
	interrupted := r.ctl.beginSpeed()
	if !interrupted || len(pingResults) != 3 {
		t.Fatalf("the interrupt must be reported and the completed ping results kept")
	}
	if closed(r.ctl.speedStop()) {
		t.Fatalf("the same interrupt must not stop the speed test as well")
	}
}

func TestRealSignalRacingTheTransitionIsNeverLost(t *testing.T) {
	for i := 0; i < 60; i++ {
		r := routeRealSignals(t)
		var pingStopped bool
		var wg sync.WaitGroup
		wg.Add(1)
		go func() {
			defer wg.Done()
			pingStopped = r.ctl.beginSpeed()
		}()
		sendRealSignal(t, syscall.SIGINT)
		select {
		case <-r.ctl.pingStop():
		case <-r.ctl.speedStop():
		case <-time.After(5 * time.Second):
			t.Fatalf("iteration %d: the signal disappeared", i)
		}
		wg.Wait()
		pingClosed, speedClosed := closed(r.ctl.pingStop()), closed(r.ctl.speedStop())
		if pingClosed == speedClosed || pingStopped != pingClosed {
			t.Fatalf("iteration %d: inconsistent classification ping=%v speed=%v reported=%v", i, pingClosed, speedClosed, pingStopped)
		}
		signal.Ignore(os.Interrupt, syscall.SIGTERM)
	}
}

func TestRealSignalsStopTheSpeedPhaseAndReleaseOnce(t *testing.T) {
	for _, sig := range []syscall.Signal{syscall.SIGINT, syscall.SIGTERM} {
		r := routeRealSignals(t)
		r.ctl.beginSpeed()
		sendRealSignal(t, sig)
		waitClosed(t, r.ctl.speedStop(), "the speed stop channel")
		waitClosed(t, r.done, "the signal listener to finish")
		if closed(r.ctl.pingStop()) {
			t.Fatalf("a speed-phase signal must not touch the ping channel")
		}
		if atomic.LoadInt32(r.releases) != 1 {
			t.Fatalf("expected exactly one release, got %d", atomic.LoadInt32(r.releases))
		}
		signal.Ignore(os.Interrupt, syscall.SIGTERM)
	}
}

func TestRealMultipleSignalsAreHandledConsistently(t *testing.T) {
	r := routeRealSignals(t)
	for i := 0; i < 3; i++ {
		sendRealSignal(t, syscall.SIGINT)
	}
	waitClosed(t, r.ctl.pingStop(), "the ping stop channel")
	if !r.ctl.beginSpeed() {
		t.Fatalf("the interrupt must be reported at the transition")
	}
	sendRealSignal(t, syscall.SIGINT)
	waitClosed(t, r.ctl.speedStop(), "the speed stop channel")
	waitClosed(t, r.done, "the signal listener to finish")
	if atomic.LoadInt32(r.releases) != 1 {
		t.Fatalf("expected exactly one release, got %d", atomic.LoadInt32(r.releases))
	}
}

type localSpeedServer struct {
	port      int
	started   chan struct{}
	proceed   chan struct{}
	proceeds  sync.Once
	downloads int32
}

func startLocalSpeedServer(t *testing.T) *localSpeedServer {
	t.Helper()
	s := &localSpeedServer{started: make(chan struct{}), proceed: make(chan struct{})}
	var first sync.Once
	handler := http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
		if req.Method == http.MethodGet {
			atomic.AddInt32(&s.downloads, 1)
			first.Do(func() {
				close(s.started)
				<-s.proceed
			})
			w.Write(make([]byte, 4096))
			return
		}
		io.Copy(io.Discard, req.Body)
		w.WriteHeader(http.StatusOK)
	})
	srv := httptest.NewUnstartedServer(handler)
	ln, err := net.Listen("tcp4", "0.0.0.0:0")
	if err != nil {
		t.Skip("cannot listen on loopback")
	}
	srv.Listener.Close()
	srv.Listener = ln
	srv.StartTLS()
	s.port = ln.Addr().(*net.TCPAddr).Port
	t.Cleanup(func() {
		s.release()
		srv.Close()
	})
	return s
}

func (s *localSpeedServer) release() {
	s.proceeds.Do(func() { close(s.proceed) })
}

func discoverLoopbackPool(t *testing.T, port int, stop <-chan struct{}) []scanner.PingResult {
	t.Helper()
	scanner.SetPorts([]int{port})
	t.Cleanup(func() { scanner.SetPorts(nil) })
	ips, _ := scanner.GenerateIPs([]string{"127.0.0.0/29"})
	pool := scanner.PingIPs(stop, ips, nil, nil)
	if len(pool) < 3 {
		t.Skipf("loopback aliases are not available, found %d", len(pool))
	}
	return pool
}

func TestRealSignalRightAfterSpeedTestingStartsKeepsCompletedWork(t *testing.T) {
	server := startLocalSpeedServer(t)
	r := routeRealSignals(t)
	pool := discoverLoopbackPool(t, server.port, r.ctl.pingStop())
	if r.ctl.beginSpeed() {
		t.Fatalf("no interrupt happened during the ping phase")
	}

	reports := make(chan scanner.SpeedReport, 1)
	go func() { reports <- scanner.SpeedTest(r.ctl.speedStop(), pool) }()

	waitClosed(t, server.started, "the first candidate's test to begin")
	sendRealSignal(t, syscall.SIGINT)
	waitClosed(t, r.ctl.speedStop(), "the speed stop channel")
	server.release()

	var report scanner.SpeedReport
	select {
	case report = <-reports:
	case <-time.After(60 * time.Second):
		t.Fatalf("the speed test never finished after the interrupt")
	}

	if report.Reason != scanner.StopInterrupted || scanEndFor(report.Reason) != scanStoppedByUser {
		t.Fatalf("the termination reason must be a manual stop, got %d", report.Reason)
	}
	if report.Tested != 1 || len(report.Results) != 1 {
		t.Fatalf("the candidate in progress must be completed and kept, and no other started: tested=%d results=%d", report.Tested, len(report.Results))
	}
	if len(pool) < 3 {
		t.Fatalf("completed ping results were lost")
	}
	if atomic.LoadInt32(r.releases) != 1 {
		t.Fatalf("expected one release, got %d", atomic.LoadInt32(r.releases))
	}
}

func TestRealSignalBeforeTheFirstSpeedTestKeepsPingResultsResumable(t *testing.T) {
	server := startLocalSpeedServer(t)
	r := routeRealSignals(t)
	pool := discoverLoopbackPool(t, server.port, r.ctl.pingStop())

	old, err := os.Getwd()
	if err != nil {
		t.Fatal(err)
	}
	if err := os.Chdir(t.TempDir()); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { os.Chdir(old) })

	r.ctl.beginSpeed()
	sendRealSignal(t, syscall.SIGINT)
	waitClosed(t, r.ctl.speedStop(), "the speed stop channel")

	cp := scanner.NewCheckpoint(1, 0, []int{server.port}, 100, 9)
	cp.MarkPingDone(pool)
	report := scanner.SpeedTest(r.ctl.speedStop(), pool)
	r.ctl.finish()
	cp.RecordSpeedOutcome(report.Reason)

	if report.Reason != scanner.StopInterrupted || report.Tested != 0 || len(report.Results) != 0 {
		t.Fatalf("nothing may be tested or invented after an immediate interrupt: %+v", report)
	}
	loaded := scanner.LoadCheckpoint()
	if loaded == nil || loaded.Phase != scanner.PhaseSpeed || len(loaded.GetPingResults()) != len(pool) {
		t.Fatalf("the completed ping results must stay resumable")
	}
}

func TestRealSignalDuringFinishedPhaseIsIgnoredByTheSearch(t *testing.T) {
	r := routeRealSignals(t)
	r.ctl.beginSpeed()
	r.ctl.finish()
	sendRealSignal(t, syscall.SIGINT)
	time.Sleep(100 * time.Millisecond)
	if closed(r.ctl.pingStop()) || closed(r.ctl.speedStop()) || atomic.LoadInt32(r.releases) != 0 {
		t.Fatalf("a signal after the search finished must not alter the finished search")
	}
}

func listenForRealSignals(t *testing.T) (chan os.Signal, *int32) {
	t.Helper()
	var releases int32
	signals := make(chan os.Signal, 8)
	signal.Notify(signals, os.Interrupt, syscall.SIGTERM)
	t.Cleanup(func() { signal.Ignore(os.Interrupt, syscall.SIGTERM) })
	return signals, &releases
}

func TestRealSignalDuringResumeInitializationIsASpeedInterrupt(t *testing.T) {
	signals, releases := listenForRealSignals(t)
	sendRealSignal(t, syscall.SIGINT)
	deadline := time.Now().Add(5 * time.Second)
	for len(signals) == 0 {
		if time.Now().After(deadline) {
			t.Fatalf("the real signal never reached the channel")
		}
		time.Sleep(time.Millisecond)
	}

	c := startInterruptHandling(signals, func() { atomic.AddInt32(releases, 1) }, true)

	waitClosed(t, c.speedStop(), "the speed stop channel")
	waitForCount(t, releases, 1)
	if closed(c.pingStop()) {
		t.Fatalf("the interruption was assigned to the ping phase")
	}
}

func TestResumedSpeedSignalKeepsActiveCandidateAndStartsNoOther(t *testing.T) {
	server := startLocalSpeedServer(t)
	pool := discoverLoopbackPool(t, server.port, make(chan struct{}))

	old, err := os.Getwd()
	if err != nil {
		t.Fatal(err)
	}
	if err := os.Chdir(t.TempDir()); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { os.Chdir(old) })

	cp := scanner.NewCheckpoint(1, 0, []int{server.port}, 100, 11)
	cp.MarkPingDone(pool)
	loaded := scanner.LoadCheckpoint()
	if loaded == nil || loaded.Phase != scanner.PhaseSpeed {
		t.Fatalf("the resumed checkpoint must be in the speed phase")
	}
	resumedPool := loaded.GetPingResults()

	signals, releases := listenForRealSignals(t)
	c := startInterruptHandling(signals, func() { atomic.AddInt32(releases, 1) }, loaded.Phase == scanner.PhaseSpeed)

	reports := make(chan scanner.SpeedReport, 1)
	go func() { reports <- scanner.SpeedTest(c.speedStop(), resumedPool) }()

	waitClosed(t, server.started, "the first candidate's test to begin")
	sendRealSignal(t, syscall.SIGINT)
	waitClosed(t, c.speedStop(), "the speed stop channel")
	waitForCount(t, releases, 1)
	server.release()

	var report scanner.SpeedReport
	select {
	case report = <-reports:
	case <-time.After(60 * time.Second):
		t.Fatalf("the resumed speed test never finished after the interrupt")
	}

	if report.Reason != scanner.StopInterrupted || scanEndFor(report.Reason) != scanStoppedByUser {
		t.Fatalf("the termination reason must be a manual stop, got %d", report.Reason)
	}
	if report.Tested != 1 || len(report.Results) != 1 {
		t.Fatalf("the active candidate must be kept and no other started: tested=%d results=%d", report.Tested, len(report.Results))
	}
	if atomic.LoadInt32(&server.downloads) != 1 {
		t.Fatalf("exactly one candidate may have been tested, the server saw %d downloads", atomic.LoadInt32(&server.downloads))
	}
	if closed(c.pingStop()) || atomic.LoadInt32(releases) != 1 {
		t.Fatalf("the interruption must be handled exactly once in the speed phase")
	}
	loaded.RecordSpeedOutcome(report.Reason)
	if again := scanner.LoadCheckpoint(); again == nil || again.Phase != scanner.PhaseSpeed || len(again.GetPingResults()) != len(pool) {
		t.Fatalf("the scan state must stay resumable and consistent with the manual stop")
	}
}