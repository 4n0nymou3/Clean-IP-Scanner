package scanner

import (
	"bytes"
	"math"
	"os"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/fatih/color"
)

func captureOutput(t *testing.T, fn func()) string {
	t.Helper()
	oldOut, oldNo := color.Output, color.NoColor
	var buf bytes.Buffer
	color.Output = &buf
	color.NoColor = true
	defer func() {
		color.Output = oldOut
		color.NoColor = oldNo
	}()
	fn()
	return buf.String()
}

func patternSpeeds(pattern string, pool []PingResult) *fakeSpeeds {
	f := newFakeSpeeds([2]float64{0, 0})
	for i := 0; i < len(pattern) && i < len(pool); i++ {
		if pattern[i] == 'S' {
			f.set(pool[i], 1.5, 0.5)
		}
	}
	return f
}

func runPattern(pattern string, poolSize int) (SpeedReport, *fakeSpeeds) {
	pool := testPool(poolSize, 443)
	f := patternSpeeds(pattern, pool)
	return adaptiveSpeedSearch(nil, pool, 10, f.probe, nil), f
}

func zeros(n int) string {
	return strings.Repeat("Z", n)
}

func successes(n int) string {
	return strings.Repeat("S", n)
}

func samePrefix(t *testing.T, results []IPResult, pool []PingResult, n int) {
	t.Helper()
	if len(results) < n {
		t.Fatalf("expected at least %d results, got %d", n, len(results))
	}
	for i := 0; i < n; i++ {
		if keyOf(PingResult{IP: results[i].IP, Port: results[i].Port}) != keyOf(pool[i]) {
			t.Fatalf("fallback %d does not keep original candidate priority", i)
		}
	}
}

func TestFailureBudgetDrainsOneCreditPerFailure(t *testing.T) {
	b := newFailureBudget()
	for i := 0; i < failureCreditBase-1; i++ {
		b.record(false)
		if b.exhausted() {
			t.Fatalf("budget exhausted after only %d failures", i+1)
		}
	}
	b.record(false)
	if !b.exhausted() || b.streak != failureCreditBase {
		t.Fatalf("budget must be exhausted after exactly %d failures", failureCreditBase)
	}
}

func TestFailureBudgetSuccessAddsCreditUpToCap(t *testing.T) {
	b := newFailureBudget()
	b.record(true)
	if b.credit != failureCreditBase+failureCreditPerSuccess || b.streak != 0 {
		t.Fatalf("a success must add credit and reset the streak, got credit=%d streak=%d", b.credit, b.streak)
	}
	for i := 0; i < 20; i++ {
		b.record(true)
	}
	if b.credit != failureCreditCap {
		t.Fatalf("credit must never exceed the cap, got %d", b.credit)
	}
}

func TestFailureBudgetReasonSeparatesSustainedFailureFromLowRate(t *testing.T) {
	long := newFailureBudget()
	for i := 0; i < failureCreditBase; i++ {
		long.record(false)
	}
	if long.reason() != StopSustainedFailure {
		t.Fatalf("a long unbroken failure streak must be reported as sustained failure")
	}
	var mixed failureBudget = failureBudget{credit: 1, streak: 5}
	mixed.record(false)
	if !mixed.exhausted() || mixed.reason() != StopLowSuccessRate {
		t.Fatalf("a short streak with exhausted credit must be reported as a low success rate")
	}
}

func TestTwentyConsecutiveFailuresIncludingInitialTen(t *testing.T) {
	pool := testPool(2000, 443)
	f := newFakeSpeeds([2]float64{0, 0})
	out := adaptiveSpeedSearch(nil, pool, 10, f.probe, nil)
	if out.Tested != 20 || len(f.calls) != 20 {
		t.Fatalf("expected exactly 20 tests including the initial 10, got tested=%d calls=%d", out.Tested, len(f.calls))
	}
	if out.Reason != StopSustainedFailure || out.FailureStreak != 20 {
		t.Fatalf("expected sustained failure after 20 tests, got reason=%d streak=%d", out.Reason, out.FailureStreak)
	}
	if len(out.Results) != 10 || out.Fallback != 10 || out.Untested() != 1980 {
		t.Fatalf("unexpected report: results=%d fallback=%d untested=%d", len(out.Results), out.Fallback, out.Untested())
	}
	samePrefix(t, out.Results, pool, 10)
	assertNoDuplicates(t, f.calls)
}

func TestPoolExhaustedBeforeThresholdIsNotAnEarlyStop(t *testing.T) {
	for _, n := range []int{1, 6, 10, 15, 19, 20} {
		out, f := runPattern("", n)
		if out.Tested != n || len(f.calls) != n || out.Reason != StopPoolExhausted {
			t.Fatalf("n=%d: expected full exhaustion, got tested=%d reason=%d", n, out.Tested, out.Reason)
		}
	}
	out, _ := runPattern("", 21)
	if out.Reason != StopSustainedFailure || out.Tested != 20 || out.Untested() != 1 {
		t.Fatalf("21 all-zero candidates must stop early after 20 tests, got reason=%d tested=%d", out.Reason, out.Tested)
	}
}

func TestHealthyYieldContinuesUntilTarget(t *testing.T) {
	for _, n := range []int{2, 3, 5, 8, 11} {
		pattern := strings.Repeat(zeros(n-1)+"S", 12)
		out, _ := runPattern(pattern, len(pattern))
		if out.Reason != StopTargetReached || out.Acceptable != 10 || out.Tested != 10*n {
			t.Fatalf("1 success in %d must reach the target, got reason=%d acceptable=%d tested=%d", n, out.Reason, out.Acceptable, out.Tested)
		}
	}
}

func TestVeryLowYieldStopsAsLowSuccessRate(t *testing.T) {
	pattern := strings.Repeat("S"+zeros(24), 30)
	out, _ := runPattern(pattern, len(pattern))
	if out.Reason != StopLowSuccessRate {
		t.Fatalf("a 1-in-25 yield must stop as low success rate, got reason=%d", out.Reason)
	}
	if out.Acceptable < 1 || out.Tested > 120 {
		t.Fatalf("unexpected search length: acceptable=%d tested=%d", out.Acceptable, out.Tested)
	}
	if out.FailureStreak >= failureCreditBase {
		t.Fatalf("a low-rate stop must not be a long streak, streak=%d", out.FailureStreak)
	}
	if len(out.Results) != 10 || out.Fallback != 10-out.Acceptable {
		t.Fatalf("output must be filled with fallback entries, got %d results and %d fallback", len(out.Results), out.Fallback)
	}
}

func TestSuccessResetsFailureStreakAndAddsCredit(t *testing.T) {
	out, _ := runPattern(zeros(15)+"S"+zeros(100), 300)
	if out.Tested != 31 || out.FailureStreak != 15 {
		t.Fatalf("expected a stop after 15+1+15 tests, got tested=%d streak=%d", out.Tested, out.FailureStreak)
	}
	if out.Reason != StopLowSuccessRate {
		t.Fatalf("a streak shorter than the base with a success present is a low success rate, got %d", out.Reason)
	}
}

func TestRecentSuccessExtendsTheSearch(t *testing.T) {
	without, _ := runPattern(zeros(100), 300)
	with, _ := runPattern(zeros(19)+"S"+zeros(100), 300)
	if without.Tested != 20 {
		t.Fatalf("baseline must stop at 20, got %d", without.Tested)
	}
	if with.Tested != 20+failureCreditPerSuccess+1 {
		t.Fatalf("a success must buy exactly %d extra tests, got %d", failureCreditPerSuccess, with.Tested-20)
	}
}

func TestHigherSuccessRateGivesMorePatience(t *testing.T) {
	one, _ := runPattern("S"+zeros(200), 300)
	three, _ := runPattern(successes(3)+zeros(200), 300)
	if three.Tested <= one.Tested {
		t.Fatalf("more recent successes must mean more patience: %d vs %d", three.Tested, one.Tested)
	}
}

func TestNoWindowCliffImmediatelyAfterRecentSuccess(t *testing.T) {
	pattern := "S" + zeros(24) + "S" + zeros(200)
	out, f := runPattern(pattern, 400)
	if out.Tested != 42 {
		t.Fatalf("expected the second success to extend the search to 42 tests, got %d", out.Tested)
	}
	firstZeroAfterSecondSuccess := 26
	if len(f.calls) <= firstZeroAfterSecondSuccess+failureCreditPerSuccess {
		t.Fatalf("search stopped right after the recent success: %d tests", len(f.calls))
	}
}

func TestSuccessAfterLongGapStillGetsItsOwnExtension(t *testing.T) {
	pattern := zeros(10) + "S" + zeros(15) + "S" + zeros(200)
	out, _ := runPattern(pattern, 400)
	if out.Acceptable != 2 {
		t.Fatalf("both successes must be counted, got %d", out.Acceptable)
	}
	secondSuccessIndex := 10 + 1 + 15
	if out.Tested-(secondSuccessIndex+1) != 5+failureCreditPerSuccess {
		t.Fatalf("the newest success must add its full credit to what was left, got tested=%d", out.Tested)
	}
}

func TestMaximumPatienceIsReachableAndExact(t *testing.T) {
	for _, successCount := range []int{3, 4, 9} {
		out, _ := runPattern(successes(successCount)+zeros(500), 600)
		if out.Reason != StopSustainedFailure || out.FailureStreak != failureCreditCap {
			t.Fatalf("%d successes: expected a stop after exactly %d consecutive failures, got streak=%d reason=%d", successCount, failureCreditCap, out.FailureStreak, out.Reason)
		}
		if out.Tested != successCount+failureCreditCap {
			t.Fatalf("%d successes: expected %d tests, got %d", successCount, successCount+failureCreditCap, out.Tested)
		}
	}
}

func TestIntermittentSuccessDoesNotDisableEarlyStopIndefinitely(t *testing.T) {
	pattern := strings.Repeat(zeros(19)+"S", 40)
	out, _ := runPattern(pattern, len(pattern))
	if !out.Reason.AutomaticEarlyStop() {
		t.Fatalf("a 1-in-20 yield must eventually stop, got reason=%d tested=%d", out.Reason, out.Tested)
	}
	if out.Tested >= len(pattern) {
		t.Fatalf("the search must not consume the whole pool, tested=%d", out.Tested)
	}
}

func TestVerySmallMeasuredSpeedDisplayedAsZeroIsAFailure(t *testing.T) {
	pool := testPool(2000, 443)
	f := newFakeSpeeds([2]float64{0.004, 0.003})
	out := adaptiveSpeedSearch(nil, pool, 10, f.probe, nil)
	if out.Reason != StopSustainedFailure || out.Tested != 20 {
		t.Fatalf("values displayed as 0.00 must count as failures, reason=%d tested=%d", out.Reason, out.Tested)
	}
	for _, r := range out.Results {
		if r.DownloadSpeed == 0 || r.UploadSpeed == 0 || !r.BothSpeedsZero() {
			t.Fatalf("measured values must be preserved and still classified as zero")
		}
	}
}

func TestInvalidMeasurementsAreTreatedAsZero(t *testing.T) {
	pool := testPool(5, 443)
	values := [][2]float64{{math.NaN(), 0}, {math.Inf(1), 0}, {-5, -5}, {0, math.NaN()}, {1, 1}}
	idx := 0
	probe := func(pr PingResult) (float64, float64) {
		v := values[idx]
		idx++
		return mbps(v[0]), mbps(v[1])
	}
	out := adaptiveSpeedSearch(nil, pool, 10, probe, nil)
	if out.Acceptable != 1 || out.Fallback != 4 || len(out.Results) != 5 {
		t.Fatalf("invalid measurements must count as zero, got acceptable=%d fallback=%d", out.Acceptable, out.Fallback)
	}
	for _, r := range out.Results {
		if math.IsNaN(r.DownloadSpeed) || math.IsNaN(r.UploadSpeed) || math.IsInf(r.DownloadSpeed, 0) || r.DownloadSpeed < 0 || r.UploadSpeed < 0 {
			t.Fatalf("an invalid value leaked into the results")
		}
	}
}

func TestInterruptDuringUnsuccessfulSequence(t *testing.T) {
	pool := testPool(2000, 443)
	f := newFakeSpeeds([2]float64{0, 0})
	f.closeAt = 14
	out := adaptiveSpeedSearch(f.stop, pool, 10, f.probe, nil)
	if out.Reason != StopInterrupted || out.Tested != 14 || len(f.calls) != 14 {
		t.Fatalf("expected a manual stop after 14 tests, got reason=%d tested=%d", out.Reason, out.Tested)
	}
	if len(out.Results) != 10 || out.Fallback != 10 {
		t.Fatalf("completed measurements must be preserved, got %d results", len(out.Results))
	}
}

func TestInterruptWhileTenthAcceptableResultCompletes(t *testing.T) {
	pool := testPool(50, 443)
	f := newFakeSpeeds([2]float64{1, 1})
	f.closeAt = 10
	out := adaptiveSpeedSearch(f.stop, pool, 10, f.probe, nil)
	if out.Reason != StopInterrupted {
		t.Fatalf("an interrupt received during the tenth test must be reported as manual, got reason=%d", out.Reason)
	}
	if out.Acceptable != 10 || len(out.Results) != 10 || out.Tested != 10 {
		t.Fatalf("the completed tenth result must be preserved, got acceptable=%d results=%d", out.Acceptable, len(out.Results))
	}
	if len(f.calls) != 10 {
		t.Fatalf("no candidate may start after the interrupt, got %d tests", len(f.calls))
	}
}

func TestInterruptWhileFinalCandidateCompletes(t *testing.T) {
	for _, n := range []int{1, 5, 12} {
		pool := testPool(n, 443)
		f := newFakeSpeeds([2]float64{0, 0})
		f.closeAt = n
		out := adaptiveSpeedSearch(f.stop, pool, 10, f.probe, nil)
		if out.Reason != StopInterrupted {
			t.Fatalf("n=%d: an interrupt during the final test must beat pool exhaustion, got reason=%d", n, out.Reason)
		}
		if out.Tested != n {
			t.Fatalf("n=%d: the final result must be preserved, tested=%d", n, out.Tested)
		}
	}
}

func TestInterruptCoincidingWithAutomaticStop(t *testing.T) {
	pool := testPool(2000, 443)
	f := newFakeSpeeds([2]float64{0, 0})
	f.closeAt = 20
	out := adaptiveSpeedSearch(f.stop, pool, 10, f.probe, nil)
	if out.Reason != StopInterrupted || out.Tested != 20 || len(out.Results) != 10 {
		t.Fatalf("manual interruption must win over the automatic stop, got reason=%d tested=%d", out.Reason, out.Tested)
	}
}

func TestInterruptBeforeAnyTest(t *testing.T) {
	pool := testPool(20, 443)
	f := newFakeSpeeds([2]float64{0, 0})
	close(f.stop)
	out := adaptiveSpeedSearch(f.stop, pool, 10, f.probe, nil)
	if out.Reason != StopInterrupted || out.Tested != 0 || len(out.Results) != 0 || len(f.calls) != 0 {
		t.Fatalf("nothing may be tested or invented after an early interrupt")
	}
}

func TestInterruptBetweenTestsStartsNoNewCandidate(t *testing.T) {
	pool := testPool(100, 443)
	f := newFakeSpeeds([2]float64{1, 1})
	f.closeAt = 3
	out := adaptiveSpeedSearch(f.stop, pool, 10, f.probe, nil)
	if out.Reason != StopInterrupted || len(f.calls) != 3 || len(out.Results) != 3 {
		t.Fatalf("expected exactly 3 completed tests, got calls=%d results=%d", len(f.calls), len(out.Results))
	}
}

func TestReportStatisticsMatchActualTests(t *testing.T) {
	pool := testPool(300, 443)
	f := patternSpeeds(zeros(5)+"S"+zeros(3)+"S"+zeros(300), pool)
	out := adaptiveSpeedSearch(nil, pool, 10, f.probe, nil)
	if out.Tested != len(f.calls) || out.Candidates != 300 || out.Untested() != 300-len(f.calls) {
		t.Fatalf("test counts disagree with the real number of tests")
	}
	zerosTested := out.Tested - out.Acceptable
	if out.Acceptable != 2 || zerosTested <= 0 {
		t.Fatalf("unexpected acceptable count %d", out.Acceptable)
	}
	if out.Fallback != countZero(out.Results) || len(out.Results) != out.Acceptable+out.Fallback {
		t.Fatalf("fallback statistic disagrees with the returned results")
	}
}

func TestProgressTotalNeverClaimsUntestedWork(t *testing.T) {
	cases := []struct {
		tested, acceptable, target, candidates, want int
	}{
		{0, 0, 10, 2000, 10},
		{0, 0, 10, 4, 4},
		{10, 7, 10, 2000, 13},
		{10, 10, 10, 2000, 10},
		{12, 9, 10, 2000, 13},
		{4, 0, 10, 4, 4},
		{15, 3, 10, 18, 18},
		{20, 0, 10, 2000, 30},
		{10, 12, 10, 50, 10},
	}
	for _, c := range cases {
		if got := progressTotal(c.tested, c.acceptable, c.target, c.candidates); got != c.want {
			t.Errorf("progressTotal%v = %d, want %d", c, got, c.want)
		}
		if got := progressTotal(c.tested, c.acceptable, c.target, c.candidates); got < c.tested || got > c.candidates {
			t.Errorf("progressTotal%v = %d outside [tested, candidates]", c, got)
		}
	}
}

func inTempDir(t *testing.T) {
	t.Helper()
	old, err := os.Getwd()
	if err != nil {
		t.Fatal(err)
	}
	if err := os.Chdir(t.TempDir()); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { os.Chdir(old) })
}

func TestReasonOutputAndCheckpointStayConsistent(t *testing.T) {
	cases := []struct {
		name         string
		poolSize     int
		fallback     [2]float64
		closeAt      int
		overrides    map[int]bool
		wantReason   StopReason
		wantMessage  string
		wantResume   bool
		wantComplete bool
	}{
		{"target", 30, [2]float64{1, 1}, 0, nil, StopTargetReached, "Search ended: 10 results with measurable speed found", false, true},
		{"exhausted", 8, [2]float64{0, 0}, 0, nil, StopPoolExhausted, "Search ended: all 8 candidates were tested", false, true},
		{"sustained", 500, [2]float64{0, 0}, 0, nil, StopSustainedFailure, "Search stopped early: the last 20 tests in a row had both speeds at 0.00 MB/s", true, false},
		{"lowrate", 500, [2]float64{0, 0}, 0, map[int]bool{5: true, 20: true, 35: true}, StopLowSuccessRate, "Search stopped early: success rate too low (3 of ", true, false},
		{"manual", 500, [2]float64{0, 0}, 5, nil, StopInterrupted, "Search stopped by user (Ctrl+C), completed results were kept", true, false},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			inTempDir(t)
			pool := testPool(c.poolSize, 443)
			f := newFakeSpeeds(c.fallback)
			for i := range c.overrides {
				f.set(pool[i], 1, 1)
			}
			f.closeAt = c.closeAt
			f.install(t)

			var report SpeedReport
			out := captureOutput(t, func() { report = SpeedTest(f.stop, pool) })

			if report.Reason != c.wantReason {
				t.Fatalf("reason %d, want %d", report.Reason, c.wantReason)
			}
			if !strings.Contains(out, c.wantMessage) {
				t.Fatalf("terminal message %q missing from:\n%s", c.wantMessage, out)
			}
			messages := 0
			for _, m := range []string{"Search ended:", "Search stopped early:", "Search stopped by user"} {
				messages += strings.Count(out, m)
			}
			if messages != 1 {
				t.Fatalf("exactly one completion reason expected, got %d", messages)
			}
			if report.Reason.Interrupted() != (c.wantReason == StopInterrupted) {
				t.Fatalf("Interrupted() disagrees with the reason")
			}
			if report.Reason.CompletesScan() != c.wantComplete {
				t.Fatalf("CompletesScan() = %v, want %v", report.Reason.CompletesScan(), c.wantComplete)
			}

			cp := NewCheckpoint(1, 0, []int{443}, 1000, 42)
			cp.MarkPingDone(pool)
			cp.RecordSpeedOutcome(report.Reason)
			loaded := LoadCheckpoint()
			if (loaded != nil) != c.wantResume {
				t.Fatalf("resumable checkpoint = %v, want %v", loaded != nil, c.wantResume)
			}
			if loaded != nil {
				if loaded.Phase != PhaseSpeed {
					t.Fatalf("a kept checkpoint must stay in the speed phase, got %s", loaded.Phase)
				}
				saved := loaded.GetPingResults()
				if len(saved) != len(pool) {
					t.Fatalf("the original responsive pool was lost: %d of %d", len(saved), len(pool))
				}
				for i := range pool {
					if keyOf(saved[i]) != keyOf(pool[i]) {
						t.Fatalf("saved candidate order changed at %d", i)
					}
				}
			}
		})
	}
}

func TestResumedSpeedPhaseRetestsTheSameCandidatePool(t *testing.T) {
	inTempDir(t)
	pool := testPool(300, 443)
	first := newFakeSpeeds([2]float64{0, 0})
	first.install(t)
	var r1 SpeedReport
	captureOutput(t, func() { r1 = SpeedTest(nil, pool) })
	cp := NewCheckpoint(1, 0, []int{443}, 1000, 7)
	cp.MarkPingDone(pool)
	cp.RecordSpeedOutcome(r1.Reason)

	loaded := LoadCheckpoint()
	if loaded == nil {
		t.Fatalf("an automatically stopped scan must remain resumable")
	}
	second := newFakeSpeeds([2]float64{1, 1})
	second.install(t)
	var r2 SpeedReport
	captureOutput(t, func() { r2 = SpeedTest(nil, loaded.GetPingResults()) })
	if r2.Reason != StopTargetReached || r2.Acceptable != 10 {
		t.Fatalf("the retry on a healthy network must succeed, got reason=%d", r2.Reason)
	}
	cp2 := loaded
	cp2.RecordSpeedOutcome(r2.Reason)
	if LoadCheckpoint() != nil {
		t.Fatalf("a successful retry must complete the checkpoint")
	}
}

func TestRecordSpeedOutcomeToleratesMissingCheckpoint(t *testing.T) {
	var cp *Checkpoint
	cp.RecordSpeedOutcome(StopTargetReached)
	cp.RecordSpeedOutcome(StopInterrupted)
}

func TestStopReasonHelpers(t *testing.T) {
	cases := map[StopReason][3]bool{
		StopTargetReached:    {false, false, true},
		StopPoolExhausted:    {false, false, true},
		StopSustainedFailure: {false, true, false},
		StopLowSuccessRate:   {false, true, false},
		StopInterrupted:      {true, false, false},
	}
	for reason, want := range cases {
		got := [3]bool{reason.Interrupted(), reason.AutomaticEarlyStop(), reason.CompletesScan()}
		if got != want {
			t.Errorf("reason %d helpers = %v, want %v", reason, got, want)
		}
	}
}

func TestEarlyStopBarEndsOnActualTestCount(t *testing.T) {
	pool := testPool(500, 443)
	f := newFakeSpeeds([2]float64{0, 0})
	f.install(t)
	var report SpeedReport
	out := captureOutput(t, func() { report = SpeedTest(nil, pool) })
	if report.Tested != 20 {
		t.Fatalf("expected 20 tests, got %d", report.Tested)
	}
	if !strings.Contains(out, "Tested 20 of 500 candidates, 0 with measurable speed, 480 not tested") {
		t.Fatalf("statistics line is wrong:\n%s", out)
	}
	if !strings.Contains(out, "10 result(s) with both speeds at 0.00 MB/s kept as fallback") {
		t.Fatalf("fallback line is wrong:\n%s", out)
	}
}

func TestAsynchronousInterruptIsConsistent(t *testing.T) {
	pool := testPool(400, 443)
	stop := make(chan struct{})
	var mu sync.Mutex
	calls := 0
	probe := func(pr PingResult) (float64, float64) {
		mu.Lock()
		calls++
		mu.Unlock()
		time.Sleep(2 * time.Millisecond)
		return mbps(1), mbps(1)
	}
	go func() {
		time.Sleep(7 * time.Millisecond)
		close(stop)
	}()
	out := adaptiveSpeedSearch(stop, pool, 10, probe, nil)
	mu.Lock()
	defer mu.Unlock()
	if out.Reason != StopInterrupted {
		t.Fatalf("expected an interrupted search, got reason=%d tested=%d", out.Reason, out.Tested)
	}
	if out.Tested != calls || len(out.Results) != out.Tested {
		t.Fatalf("every completed test must be reported: tested=%d calls=%d results=%d", out.Tested, calls, len(out.Results))
	}
	if out.Tested >= 10 {
		t.Fatalf("the search kept starting tests after the interrupt: %d", out.Tested)
	}
}