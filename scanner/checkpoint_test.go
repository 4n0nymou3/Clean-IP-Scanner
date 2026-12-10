package scanner

import (
	"encoding/json"
	"os"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

func newTestCheckpoint(progress int) *Checkpoint {
	cp := NewCheckpoint(1, 0, []int{443}, 1000, 42)
	cp.ProgressIndex = progress
	return cp
}

func blockCommitOf(t *testing.T, seq uint64) (release func(), blocked <-chan struct{}) {
	t.Helper()
	gate := make(chan struct{})
	reached := make(chan struct{})
	var once sync.Once
	checkpointBeforeCommit = func(s uint64) {
		if s == seq {
			once.Do(func() { close(reached) })
			<-gate
		}
	}
	var released sync.Once
	t.Cleanup(func() {
		released.Do(func() { close(gate) })
		waitForPendingCheckpointSaves()
		checkpointBeforeCommit = nil
	})
	return func() { released.Do(func() { close(gate) }) }, reached
}

func nextSeq() uint64 {
	return atomic.LoadUint64(&checkpointNextSeq) + 1
}

func readRawCheckpoint(t *testing.T) Checkpoint {
	t.Helper()
	data, err := os.ReadFile(checkpointFile)
	if err != nil {
		t.Fatalf("checkpoint file missing: %v", err)
	}
	var cp Checkpoint
	if err := json.Unmarshal(data, &cp); err != nil {
		t.Fatalf("checkpoint file is not valid JSON: %v", err)
	}
	return cp
}

func assertNoTempFile(t *testing.T) {
	t.Helper()
	if _, err := os.Stat(checkpointFile + ".tmp"); !os.IsNotExist(err) {
		t.Fatalf("temporary checkpoint file was left behind")
	}
}

func TestOlderSnapshotCannotOverwriteNewerOne(t *testing.T) {
	inTempDir(t)
	older := takeCheckpointSnapshot(newTestCheckpoint(100))
	newerCP := newTestCheckpoint(900)
	newerCP.Phase = PhaseSpeed
	newer := takeCheckpointSnapshot(newerCP)

	if err := commitCheckpoint(newer); err != nil {
		t.Fatal(err)
	}
	if err := commitCheckpoint(older); err != nil {
		t.Fatal(err)
	}
	got := readRawCheckpoint(t)
	if got.ProgressIndex != 900 || got.Phase != PhaseSpeed {
		t.Fatalf("an older snapshot replaced a newer one: %+v", got)
	}
	assertNoTempFile(t)
}

func TestAsyncSaveFinishingAfterSynchronousSaveIsDiscarded(t *testing.T) {
	inTempDir(t)
	release, blocked := blockCommitOf(t, nextSeq())

	cp := newTestCheckpoint(500)
	cp.SaveAsync()
	<-blocked

	pool := testPool(5, 443)
	cp.MarkPingDone(pool)

	release()
	waitForPendingCheckpointSaves()

	got := readRawCheckpoint(t)
	if got.Phase != PhaseSpeed || got.ProgressIndex != cp.TotalIPs || len(got.PingResults) != 5 {
		t.Fatalf("the stale asynchronous save overwrote the final state: %+v", got)
	}
	assertNoTempFile(t)
}

func TestConsecutiveAsyncRequestsPersistTheLatestState(t *testing.T) {
	inTempDir(t)
	release, blocked := blockCommitOf(t, nextSeq())

	cp := newTestCheckpoint(1)
	cp.SaveAsync()
	<-blocked
	for i := 2; i <= 40; i++ {
		cp.ProgressIndex = i
		cp.SaveAsync()
	}
	release()
	waitForPendingCheckpointSaves()

	got := readRawCheckpoint(t)
	if got.ProgressIndex != 40 {
		t.Fatalf("the latest requested state must be persisted, got progress %d", got.ProgressIndex)
	}
	assertNoTempFile(t)
}

func TestTransitionWhileAsyncSavePendingIsNotUndone(t *testing.T) {
	inTempDir(t)
	release, blocked := blockCommitOf(t, nextSeq())

	cp := newTestCheckpoint(10)
	cp.SaveAsync()
	<-blocked
	cp.MarkCompleted()

	release()
	waitForPendingCheckpointSaves()

	got := readRawCheckpoint(t)
	if !got.Completed || got.Phase != PhaseDone {
		t.Fatalf("a pending save resurrected an unfinished scan: %+v", got)
	}
	if LoadCheckpoint() != nil {
		t.Fatalf("a completed scan must not be offered for resume")
	}
	assertNoTempFile(t)
}

func TestDeleteWaitsForPendingAsyncSave(t *testing.T) {
	inTempDir(t)
	release, blocked := blockCommitOf(t, nextSeq())

	cp := newTestCheckpoint(10)
	cp.SaveAsync()
	<-blocked

	deleted := make(chan struct{})
	go func() {
		DeleteCheckpoint()
		close(deleted)
	}()
	select {
	case <-deleted:
		t.Fatalf("DeleteCheckpoint returned while an asynchronous save was still pending")
	case <-time.After(50 * time.Millisecond):
	}

	release()
	<-deleted

	if _, err := os.Stat(checkpointFile); !os.IsNotExist(err) {
		t.Fatalf("a pending save recreated the checkpoint after it was deleted")
	}
	assertNoTempFile(t)
}

func TestConcurrentSavesLeaveTheLatestStateAndAValidFile(t *testing.T) {
	inTempDir(t)
	var order sync.Mutex
	var wg sync.WaitGroup
	last := -1
	for i := 0; i < 60; i++ {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			order.Lock()
			defer order.Unlock()
			cp := newTestCheckpoint(i)
			if i%3 == 0 {
				cp.Save()
			} else {
				cp.SaveAsync()
			}
			last = i
		}(i)
	}
	wg.Wait()
	waitForPendingCheckpointSaves()

	got := readRawCheckpoint(t)
	if got.ProgressIndex != last {
		t.Fatalf("expected the state requested last (%d) to be persisted, got %d", last, got.ProgressIndex)
	}
	assertNoTempFile(t)
}

func TestTemporaryFileIsNeverWrittenByTwoSavesAtOnce(t *testing.T) {
	inTempDir(t)
	var active, peak int32
	original := writeCheckpointTemp
	writeCheckpointTemp = func(path string, data []byte) error {
		n := atomic.AddInt32(&active, 1)
		for {
			p := atomic.LoadInt32(&peak)
			if n <= p || atomic.CompareAndSwapInt32(&peak, p, n) {
				break
			}
		}
		time.Sleep(time.Millisecond)
		err := original(path, data)
		atomic.AddInt32(&active, -1)
		return err
	}
	t.Cleanup(func() { writeCheckpointTemp = original })

	var wg sync.WaitGroup
	for i := 0; i < 30; i++ {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			cp := newTestCheckpoint(i)
			if i%2 == 0 {
				cp.Save()
			} else {
				cp.SaveAsync()
			}
		}(i)
	}
	wg.Wait()
	waitForPendingCheckpointSaves()

	if atomic.LoadInt32(&peak) != 1 {
		t.Fatalf("the temporary file was written by %d saves at the same time", peak)
	}
	readRawCheckpoint(t)
	assertNoTempFile(t)
}

func TestFailedWriteKeepsThePreviousCheckpointIntact(t *testing.T) {
	inTempDir(t)
	cp := newTestCheckpoint(7)
	cp.Save()

	original := writeCheckpointTemp
	writeCheckpointTemp = func(path string, data []byte) error {
		os.WriteFile(path, data[:len(data)/2], 0644)
		return os.ErrInvalid
	}
	cp.ProgressIndex = 8
	cp.Save()
	writeCheckpointTemp = original

	got := readRawCheckpoint(t)
	if got.ProgressIndex != 7 {
		t.Fatalf("a failed save damaged the committed checkpoint: %+v", got)
	}
	assertNoTempFile(t)

	cp.ProgressIndex = 9
	cp.Save()
	if readRawCheckpoint(t).ProgressIndex != 9 {
		t.Fatalf("saving must work again after a failed save")
	}
}

func TestLeftoverTemporaryFileNeverAffectsResume(t *testing.T) {
	inTempDir(t)
	cp := newTestCheckpoint(33)
	cp.MarkPingDone(testPool(4, 443))
	os.WriteFile(checkpointFile+".tmp", []byte("{ partial"), 0644)

	loaded := LoadCheckpoint()
	if loaded == nil || loaded.Phase != PhaseSpeed || len(loaded.GetPingResults()) != 4 {
		t.Fatalf("a leftover temporary file must not change what Resume loads")
	}

	cp.ProgressIndex = 34
	cp.Save()
	assertNoTempFile(t)
}

func TestCorruptFinalFileIsNotLoaded(t *testing.T) {
	inTempDir(t)
	os.WriteFile(checkpointFile, []byte(`{"mode":1,"total_ips":`), 0644)
	if LoadCheckpoint() != nil {
		t.Fatalf("a partially written checkpoint must never be loaded")
	}
}

func TestResumeLoadsLatestStateThroughTheWholeLifecycle(t *testing.T) {
	inTempDir(t)
	pool := testPool(6, 443)
	cp := newTestCheckpoint(0)

	for i := 1; i <= 25; i++ {
		cp.ProgressIndex = i * 10
		cp.SetPingResults(pool[:i%len(pool)+1])
		cp.SaveAsync()
	}
	cp.MarkPingDone(pool)

	loaded := LoadCheckpoint()
	if loaded == nil || loaded.Phase != PhaseSpeed || loaded.ProgressIndex != loaded.TotalIPs {
		t.Fatalf("resume must see the finished ping phase, got %+v", loaded)
	}
	saved := loaded.GetPingResults()
	if len(saved) != len(pool) {
		t.Fatalf("all responsive IPs must be present, got %d of %d", len(saved), len(pool))
	}
	for i := range pool {
		if keyOf(saved[i]) != keyOf(pool[i]) {
			t.Fatalf("saved order changed at %d", i)
		}
	}
	waitForPendingCheckpointSaves()
	again := LoadCheckpoint()
	if again == nil || again.Phase != PhaseSpeed || len(again.GetPingResults()) != len(pool) {
		t.Fatalf("a late asynchronous save changed the committed state")
	}
}

func TestCheckpointStateAfterEachSpeedOutcome(t *testing.T) {
	cases := []struct {
		reason     StopReason
		wantResume bool
	}{
		{StopTargetReached, false},
		{StopPoolExhausted, false},
		{StopSustainedFailure, true},
		{StopLowSuccessRate, true},
		{StopInterrupted, true},
	}
	for _, c := range cases {
		inTempDir(t)
		pool := testPool(8, 443)
		cp := newTestCheckpoint(0)
		cp.SaveAsync()
		cp.MarkPingDone(pool)
		cp.RecordSpeedOutcome(c.reason)
		waitForPendingCheckpointSaves()

		loaded := LoadCheckpoint()
		if (loaded != nil) != c.wantResume {
			t.Fatalf("reason %d: resumable=%v, want %v", c.reason, loaded != nil, c.wantResume)
		}
		if loaded != nil && (loaded.Phase != PhaseSpeed || len(loaded.GetPingResults()) != len(pool)) {
			t.Fatalf("reason %d: the responsive pool must stay intact in the speed phase", c.reason)
		}
	}
}

func TestStartingANewScanRemovesBothFiles(t *testing.T) {
	inTempDir(t)
	cp := newTestCheckpoint(5)
	cp.Save()
	os.WriteFile(checkpointFile+".tmp", []byte("x"), 0644)
	DeleteCheckpoint()
	if LoadCheckpoint() != nil {
		t.Fatalf("no checkpoint may remain after a new scan is chosen")
	}
	assertNoTempFile(t)
	newCP := newTestCheckpoint(1)
	newCP.Save()
	if readRawCheckpoint(t).ProgressIndex != 1 {
		t.Fatalf("a new scan must be able to save after the old checkpoint was deleted")
	}
}