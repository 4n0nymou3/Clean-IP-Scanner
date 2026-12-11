package main

import (
	"os"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/fatih/color"
)

func closed(ch <-chan struct{}) bool {
	select {
	case <-ch:
		return true
	default:
		return false
	}
}

func TestSignalDuringPingStopsOnlyThePingPhase(t *testing.T) {
	c := newInterruptController(func() {})
	if c.handleSignal() != interruptStopPing {
		t.Fatalf("a signal during the ping phase must be classified as a ping interrupt")
	}
	if !closed(c.pingStop()) || closed(c.speedStop()) {
		t.Fatalf("only the ping stop channel may be closed")
	}
	if c.currentPhase() != phasePing {
		t.Fatalf("handling a signal must not change the phase")
	}
}

func TestSignalDuringSpeedStopsOnlyTheSpeedPhase(t *testing.T) {
	c := newInterruptController(func() {})
	c.beginSpeed()
	if c.handleSignal() != interruptStopSpeed {
		t.Fatalf("a signal during the speed phase must be classified as a speed interrupt")
	}
	if closed(c.pingStop()) || !closed(c.speedStop()) {
		t.Fatalf("only the speed stop channel may be closed")
	}
}

func TestBeginSpeedReportsAnEarlierPingInterrupt(t *testing.T) {
	quiet := newInterruptController(func() {})
	if quiet.beginSpeed() {
		t.Fatalf("no ping interrupt happened")
	}
	c := newInterruptController(func() {})
	c.handleSignal()
	if !c.beginSpeed() {
		t.Fatalf("an interrupt received before the transition must be reported")
	}
	if closed(c.speedStop()) {
		t.Fatalf("an interrupt consumed by the ping phase must not also stop the speed test")
	}
}

func TestRepeatedSignalsAreHarmless(t *testing.T) {
	c := newInterruptController(func() {})
	for i := 0; i < 5; i++ {
		if c.handleSignal() != interruptStopPing {
			t.Fatalf("repeat %d changed the classification", i)
		}
	}
	c.beginSpeed()
	for i := 0; i < 5; i++ {
		if c.handleSignal() != interruptStopSpeed {
			t.Fatalf("speed repeat %d changed the classification", i)
		}
	}
}

func TestSignalAfterFinishChangesNothing(t *testing.T) {
	c := newInterruptController(func() {})
	c.beginSpeed()
	c.finish()
	if c.handleSignal() != interruptAfterFinish {
		t.Fatalf("a late signal must be recognised as arriving after the search")
	}
	if closed(c.pingStop()) || closed(c.speedStop()) {
		t.Fatalf("a late signal must not close any stop channel")
	}
}

func TestTransitionNeverLosesOrDuplicatesASignal(t *testing.T) {
	for i := 0; i < 1500; i++ {
		c := newInterruptController(func() {})
		var wg sync.WaitGroup
		var pingStopped bool
		signalFirst := i%2 == 0
		offset := time.Duration(i%6) * 40 * time.Microsecond
		wg.Add(2)
		go func() {
			defer wg.Done()
			if !signalFirst {
				time.Sleep(offset)
			}
			c.handleSignal()
		}()
		go func() {
			defer wg.Done()
			if signalFirst {
				time.Sleep(offset)
			}
			pingStopped = c.beginSpeed()
		}()
		wg.Wait()
		pingClosed, speedClosed := closed(c.pingStop()), closed(c.speedStop())
		if pingClosed == speedClosed {
			t.Fatalf("iteration %d: the signal was lost or applied twice (ping=%v speed=%v)", i, pingClosed, speedClosed)
		}
		if pingStopped != pingClosed {
			t.Fatalf("iteration %d: beginSpeed reported %v but the ping channel state is %v", i, pingStopped, pingClosed)
		}
	}
}

func TestListenReleasesTheSignalHandlerOnlyOnceInTheSpeedPhase(t *testing.T) {
	var releases int32
	c := newInterruptController(func() { atomic.AddInt32(&releases, 1) })
	signals := make(chan os.Signal, 4)

	signals <- os.Interrupt
	signals <- os.Interrupt
	c.beginSpeed()
	signals <- os.Interrupt
	signals <- os.Interrupt
	close(signals)
	c.listen(signals)

	if atomic.LoadInt32(&releases) != 1 {
		t.Fatalf("the handler must be released exactly once, got %d", releases)
	}
	if !closed(c.speedStop()) {
		t.Fatalf("the speed stop channel must be closed")
	}
}

func TestListenKeepsWorkingAfterPingInterrupts(t *testing.T) {
	var releases int32
	c := newInterruptController(func() { atomic.AddInt32(&releases, 1) })
	signals := make(chan os.Signal, 3)
	signals <- os.Interrupt
	signals <- os.Interrupt
	signals <- os.Interrupt
	close(signals)
	c.listen(signals)

	if atomic.LoadInt32(&releases) != 0 {
		t.Fatalf("ping interrupts must never release the signal handler")
	}
	if !closed(c.pingStop()) || closed(c.speedStop()) {
		t.Fatalf("unexpected channel state after repeated ping interrupts")
	}
}

func TestFinishedPhaseSignalsDoNotReleaseTheHandler(t *testing.T) {
	var releases int32
	c := newInterruptController(func() { atomic.AddInt32(&releases, 1) })
	c.beginSpeed()
	c.finish()
	signals := make(chan os.Signal, 2)
	signals <- os.Interrupt
	signals <- os.Interrupt
	close(signals)
	c.listen(signals)
	if atomic.LoadInt32(&releases) != 0 || closed(c.speedStop()) {
		t.Fatalf("a signal after the search finished must not act on the finished search")
	}
}

func waitForCount(t *testing.T, counter *int32, want int32) {
	t.Helper()
	deadline := time.Now().Add(5 * time.Second)
	for atomic.LoadInt32(counter) != want {
		if time.Now().After(deadline) {
			t.Fatalf("timed out waiting for count %d, got %d", want, atomic.LoadInt32(counter))
		}
		time.Sleep(time.Millisecond)
	}
}

func waitForClosed(t *testing.T, ch <-chan struct{}) {
	t.Helper()
	select {
	case <-ch:
	case <-time.After(5 * time.Second):
		t.Fatalf("timed out waiting for a stop channel")
	}
}

func TestSignalPendingBeforeResumeStartsIsASpeedInterrupt(t *testing.T) {
	var releases int32
	signals := make(chan os.Signal, 4)
	signals <- os.Interrupt

	c := startInterruptHandling(signals, func() { atomic.AddInt32(&releases, 1) }, true)

	waitForClosed(t, c.speedStop())
	waitForCount(t, &releases, 1)
	if closed(c.pingStop()) {
		t.Fatalf("a signal during resume initialization must not be assigned to the ping phase")
	}
	if c.currentPhase() != phaseSpeed {
		t.Fatalf("a resumed scan must already be in the speed phase")
	}
}

func TestResumeStartsInTheSpeedPhaseBeforeAnySignalIsProcessed(t *testing.T) {
	signals := make(chan os.Signal, 1)
	c := startInterruptHandling(signals, func() {}, true)
	if c.currentPhase() != phaseSpeed {
		t.Fatalf("the controller must be in the speed phase as soon as handling starts")
	}
	if closed(c.pingStop()) || closed(c.speedStop()) {
		t.Fatalf("starting must not close any stop channel")
	}
}

func TestResumedSpeedInterruptIsHandledExactlyOnce(t *testing.T) {
	var releases int32
	signals := make(chan os.Signal, 8)
	for i := 0; i < 5; i++ {
		signals <- os.Interrupt
	}
	c := startInterruptHandling(signals, func() { atomic.AddInt32(&releases, 1) }, true)
	waitForClosed(t, c.speedStop())
	waitForCount(t, &releases, 1)
	time.Sleep(20 * time.Millisecond)
	if atomic.LoadInt32(&releases) != 1 {
		t.Fatalf("the interruption must be acknowledged exactly once, got %d releases", releases)
	}
	if closed(c.pingStop()) {
		t.Fatalf("no extra signal may reach the ping phase")
	}
}

type signalingWriter struct {
	once  sync.Once
	wrote chan struct{}
}

func (w *signalingWriter) Write(p []byte) (int, error) {
	w.once.Do(func() { close(w.wrote) })
	return len(p), nil
}

func TestSignalPendingBeforeANormalScanStartsStillStopsPing(t *testing.T) {
	var releases int32
	signals := make(chan os.Signal, 2)
	signals <- os.Interrupt

	writer := &signalingWriter{wrote: make(chan struct{})}
	oldOut, oldNoColor := color.Output, color.NoColor
	color.Output, color.NoColor = writer, true
	defer func() { color.Output, color.NoColor = oldOut, oldNoColor }()

	c := startInterruptHandling(signals, func() { atomic.AddInt32(&releases, 1) }, false)

	waitForClosed(t, c.pingStop())
	waitForClosed(t, writer.wrote)
	if closed(c.speedStop()) || c.currentPhase() != phasePing {
		t.Fatalf("a ping-phase interrupt must keep its existing behaviour")
	}
	if atomic.LoadInt32(&releases) != 0 {
		t.Fatalf("a ping interrupt must not release the signal handler")
	}
	if !c.beginSpeed() {
		t.Fatalf("the ping interrupt must still be reported at the transition")
	}
}