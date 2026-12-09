package scanner

import (
	"bytes"
	"fmt"
	"strings"
	"testing"

	"github.com/fatih/color"
)

func captureStdout(t *testing.T, fn func()) string {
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

func TestFailureTrackerStreakAndPatience(t *testing.T) {
	var f failureTracker
	for i := 0; i < 19; i++ {
		f.record(false)
	}
	if f.unproductive() {
		t.Fatalf("19 consecutive failures must not trigger the stop")
	}
	f.record(false)
	if !f.unproductive() {
		t.Fatalf("20 consecutive failures with no success must trigger the stop")
	}
	f.record(true)
	if f.unproductive() || f.streak != 0 {
		t.Fatalf("a success must reset the failure streak")
	}
}

func TestFailureTrackerPatienceGrowsWithObservedYield(t *testing.T) {
	build := func(successes, total int) *failureTracker {
		f := &failureTracker{}
		for i := 0; i < total; i++ {
			f.record(i < successes)
		}
		return f
	}
	if got := build(0, 30).requiredStreak(); got != earlyStopMinStreak {
		t.Fatalf("no successes must need the base streak, got %d", got)
	}
	high := build(20, 40).requiredStreak()
	mid := build(4, 40).requiredStreak()
	low := build(2, 40).requiredStreak()
	if !(high <= mid && mid <= low) {
		t.Fatalf("patience must not shrink as yield drops: %d %d %d", high, mid, low)
	}
	if high != earlyStopMinStreak || low > earlyStopMaxStreak || mid <= earlyStopMinStreak {
		t.Fatalf("patience outside expected bounds: %d %d %d", high, mid, low)
	}
}

func TestFailureTrackerOldSuccessesFadeFromWindow(t *testing.T) {
	var f failureTracker
	f.record(true)
	for i := 0; i < earlyStopWindow+5; i++ {
		f.record(false)
	}
	if f.recentSuccesses() != 0 {
		t.Fatalf("an old success must leave the rolling window")
	}
}

func TestAllInitialTenZeroStopsNearTwentyIncludingInitialTests(t *testing.T) {
	pool := testPool(2000, 443)
	f := newFakeSpeeds([2]float64{0, 0})
	out := adaptiveSpeedSearch(nil, pool, 10, f.probe, nil)
	if out.tested != 20 || len(f.calls) != 20 {
		t.Fatalf("expected 20 tests in total (10 initial + 10 more), got tested=%d calls=%d", out.tested, len(f.calls))
	}
	if out.reason != stopEarlyUnproductive {
		t.Fatalf("expected an early stop, got reason %d", out.reason)
	}
	if len(out.results) != 10 || countZero(out.results) != 10 {
		t.Fatalf("early stop must still return 10 fallback results, got %d", len(out.results))
	}
	samePrefix(t, out.results, pool, 10)
	assertNoDuplicates(t, f.calls)
}

func TestSustainedFailureDoesNotExhaustLargePool(t *testing.T) {
	pool := testPool(5000, 443)
	f := newFakeSpeeds([2]float64{0, 0})
	out := adaptiveSpeedSearch(nil, pool, 10, f.probe, nil)
	if out.tested >= 100 {
		t.Fatalf("a hopeless pool must not be searched at length, tested=%d", out.tested)
	}
	if len(out.results) != 10 {
		t.Fatalf("expected 10 results, got %d", len(out.results))
	}
}

func TestAllCandidatesZeroInSmallPoolIsExhaustedNotEarlyStopped(t *testing.T) {
	for _, n := range []int{6, 10, 15, 19, 20} {
		pool := testPool(n, 443)
		f := newFakeSpeeds([2]float64{0, 0})
		out := adaptiveSpeedSearch(nil, pool, 10, f.probe, nil)
		if out.tested != n || len(f.calls) != n {
			t.Fatalf("n=%d: every available candidate must be tested, got %d", n, out.tested)
		}
		if out.reason != stopPoolExhausted {
			t.Fatalf("n=%d: expected pool exhaustion, got reason %d", n, out.reason)
		}
		wantResults := n
		if wantResults > 10 {
			wantResults = 10
		}
		if len(out.results) != wantResults || countZero(out.results) != wantResults {
			t.Fatalf("n=%d: expected %d fallback results, got %d", n, wantResults, len(out.results))
		}
	}
}

func TestSomeAcceptableThenSustainedFailureKeepsAllAndFillsFallback(t *testing.T) {
	pool := testPool(500, 443)
	f := newFakeSpeeds([2]float64{0, 0})
	for _, i := range []int{0, 1, 2} {
		f.set(pool[i], 1+float64(i), 1)
	}
	out := adaptiveSpeedSearch(nil, pool, 10, f.probe, nil)
	if out.reason != stopEarlyUnproductive {
		t.Fatalf("expected an early stop, got reason %d", out.reason)
	}
	if out.tested < 23 || out.tested > 45 {
		t.Fatalf("expected the stop shortly after 20 failures following the last success, tested=%d", out.tested)
	}
	if out.acceptable != 3 || len(out.results) != 10 || countZero(out.results) != 7 {
		t.Fatalf("expected 3 acceptable + 7 fallback, got acceptable=%d total=%d zero=%d", out.acceptable, len(out.results), countZero(out.results))
	}
	for i := 0; i < 3; i++ {
		if out.results[i].BothSpeedsZero() {
			t.Fatalf("acceptable results must rank before fallback ones")
		}
	}
	samePrefix(t, out.results[3:], pool[3:], 7)
}

func TestSuccessAfterSeveralFailuresKeepsSearchGoing(t *testing.T) {
	pool := testPool(500, 443)
	f := newFakeSpeeds([2]float64{0, 0})
	f.set(pool[17], 1, 1)
	out := adaptiveSpeedSearch(nil, pool, 10, f.probe, nil)
	if out.tested <= 20 {
		t.Fatalf("a success at position 18 must extend the search beyond 20 tests, tested=%d", out.tested)
	}
	if out.acceptable != 1 || out.results[0].BothSpeedsZero() {
		t.Fatalf("the late success must be kept and ranked first")
	}
}

func TestIsolatedSuccessDoesNotDisableFailureDetection(t *testing.T) {
	pool := testPool(2000, 443)
	f := newFakeSpeeds([2]float64{0, 0})
	f.set(pool[12], 1, 1)
	out := adaptiveSpeedSearch(nil, pool, 10, f.probe, nil)
	if out.reason != stopEarlyUnproductive || out.tested > 45 {
		t.Fatalf("one success must not keep the search running, reason=%d tested=%d", out.reason, out.tested)
	}
	if out.acceptable != 1 || len(out.results) != 10 || countZero(out.results) != 9 {
		t.Fatalf("expected 1 acceptable + 9 fallback, got acceptable=%d total=%d zero=%d", out.acceptable, len(out.results), countZero(out.results))
	}
}

func everyNth(pool []PingResult, f *fakeSpeeds, n int) {
	for i := n - 1; i < len(pool); i += n {
		f.set(pool[i], 1, 0.5)
	}
}

func TestReasonableSuccessRateKeepsSearchUntilTargetReached(t *testing.T) {
	for _, n := range []int{3, 8, 12, 15} {
		pool := testPool(500, 443)
		f := newFakeSpeeds([2]float64{0, 0})
		everyNth(pool, f, n)
		out := adaptiveSpeedSearch(nil, pool, 10, f.probe, nil)
		if out.reason != stopTargetReached || out.acceptable != 10 {
			t.Fatalf("1 success in %d: expected the full 10, got reason=%d acceptable=%d tested=%d", n, out.reason, out.acceptable, out.tested)
		}
		if out.tested != 10*n {
			t.Fatalf("1 success in %d: expected exactly %d tests, got %d", n, 10*n, out.tested)
		}
	}
}

func TestExtremelyLowSuccessRateStopsEarly(t *testing.T) {
	pool := testPool(2000, 443)
	f := newFakeSpeeds([2]float64{0, 0})
	f.set(pool[3], 1, 1)
	f.set(pool[17], 1, 1)
	out := adaptiveSpeedSearch(nil, pool, 10, f.probe, nil)
	if out.reason != stopEarlyUnproductive || out.tested > 60 {
		t.Fatalf("two successes in about 45 tests must stop early, reason=%d tested=%d", out.reason, out.tested)
	}
	if out.tested <= 38 {
		t.Fatalf("an earlier success must make the search more patient than plain 20 failures, tested=%d", out.tested)
	}
	if out.acceptable != 2 || len(out.results) != 10 {
		t.Fatalf("the success must be kept and the output filled to 10, acceptable=%d total=%d", out.acceptable, len(out.results))
	}
}

func TestTinyPositiveSpeedsCountTowardEarlyStopAndStayRecorded(t *testing.T) {
	pool := testPool(2000, 443)
	f := newFakeSpeeds([2]float64{0.004, 0.003})
	out := adaptiveSpeedSearch(nil, pool, 10, f.probe, nil)
	if out.reason != stopEarlyUnproductive || out.tested != 20 {
		t.Fatalf("values displayed as 0.00 must be failures, reason=%d tested=%d", out.reason, out.tested)
	}
	for _, r := range out.results {
		if r.DownloadSpeed == 0 || !r.BothSpeedsZero() {
			t.Fatalf("measured values must be preserved and still classified as zero")
		}
	}
}

func TestTargetReachedBeatsEarlyStop(t *testing.T) {
	pool := testPool(500, 443)
	f := newFakeSpeeds([2]float64{1, 1})
	for _, i := range []int{0, 1, 2, 3, 4} {
		f.set(pool[i], 0, 0)
	}
	out := adaptiveSpeedSearch(nil, pool, 10, f.probe, nil)
	if out.reason != stopTargetReached || out.tested != 15 || countZero(out.results) != 0 {
		t.Fatalf("expected a normal finish after 15 tests, reason=%d tested=%d", out.reason, out.tested)
	}
}

func TestInterruptDuringFailureStreakKeepsAllCompletedResults(t *testing.T) {
	pool := testPool(2000, 443)
	f := newFakeSpeeds([2]float64{0, 0})
	f.closeAt = 14
	out := adaptiveSpeedSearch(f.stop, pool, 10, f.probe, nil)
	if out.reason != stopInterrupted || out.tested != 14 || len(f.calls) != 14 {
		t.Fatalf("expected a manual stop after 14 tests, reason=%d tested=%d", out.reason, out.tested)
	}
	if len(out.results) != 10 || countZero(out.results) != 10 {
		t.Fatalf("completed zero results must be preserved, got %d", len(out.results))
	}
	for _, r := range out.results {
		found := false
		for _, k := range f.calls {
			if k == keyOf(PingResult{IP: r.IP, Port: r.Port}) {
				found = true
			}
		}
		if !found {
			t.Fatalf("untested candidate reported as a result")
		}
	}
}

func TestInterruptCoincidingWithEarlyStopIsReportedAsManual(t *testing.T) {
	pool := testPool(2000, 443)
	f := newFakeSpeeds([2]float64{0, 0})
	f.closeAt = 20
	out := adaptiveSpeedSearch(f.stop, pool, 10, f.probe, nil)
	if out.reason != stopInterrupted || out.tested != 20 || len(out.results) != 10 {
		t.Fatalf("manual interruption must take priority, reason=%d tested=%d results=%d", out.reason, out.tested, len(out.results))
	}
}

func TestEarlyStopNeverCountsUntestedCandidates(t *testing.T) {
	pool := testPool(3000, 443)
	f := newFakeSpeeds([2]float64{0, 0})
	out := adaptiveSpeedSearch(nil, pool, 10, f.probe, nil)
	if out.tested != len(f.calls) {
		t.Fatalf("tested count must equal the actual tests")
	}
	if len(out.results) > out.tested {
		t.Fatalf("results (%d) exceed completed tests (%d)", len(out.results), out.tested)
	}
}

func TestMultiPortEarlyStopFollowsCandidateOrderWithoutRepeats(t *testing.T) {
	setPorts(t, 443, 8443)
	var pool []PingResult
	for i := 0; i < 150; i++ {
		pool = append(pool, testPing(i, 443), testPing(i, 8443))
	}
	candidates := orderedSpeedCandidates(pool)
	f := newFakeSpeeds([2]float64{0, 0})
	out := adaptiveSpeedSearch(nil, candidates, 10, f.probe, nil)
	if out.reason != stopEarlyUnproductive || out.tested != 20 {
		t.Fatalf("expected an early stop at 20 tests, reason=%d tested=%d", out.reason, out.tested)
	}
	assertNoDuplicates(t, f.calls)
	for i, k := range f.calls {
		if k != keyOf(candidates[i]) {
			t.Fatalf("test %d deviated from candidate order", i)
		}
	}
	seenIP := map[string]bool{}
	for _, r := range out.results {
		if seenIP[r.IP.String()] {
			t.Fatalf("unique-IP priority lost: %s repeated among the first 10", r.IP)
		}
		seenIP[r.IP.String()] = true
	}
}

func TestNormalAndXrayStopEarlyIdentically(t *testing.T) {
	pool := testPool(2000, 443)
	run := func(fn func(<-chan struct{}, []PingResult) []IPResult) ([]string, []string) {
		f := newFakeSpeeds([2]float64{0, 0})
		f.set(pool[3], 1, 1)
		f.install(t)
		results := fn(nil, pool)
		return resultSignature(results), append([]string{}, f.calls...)
	}
	ns, nc := run(SpeedTest)
	xs, xc := run(SpeedTestViaXray)
	if fmt.Sprint(ns) != fmt.Sprint(xs) || fmt.Sprint(nc) != fmt.Sprint(xc) {
		t.Fatalf("modes diverge")
	}
	if len(nc) < 23 || len(nc) > 60 || len(ns) != 10 {
		t.Fatalf("expected an early stop with 10 results, got %d tests and %d results", len(nc), len(ns))
	}
	assertNoDuplicates(t, nc)
}

func TestCompletionReasonsAreDistinguishableInOutput(t *testing.T) {
	cases := []struct {
		name  string
		pool  []PingResult
		setup func(f *fakeSpeeds, pool []PingResult)
		want  string
	}{
		{"target", testPool(30, 443), func(f *fakeSpeeds, p []PingResult) { f.fallback = [2]float64{1, 1} }, "Search ended: 10 results with measurable speed found"},
		{"exhausted", testPool(8, 443), func(f *fakeSpeeds, p []PingResult) { f.fallback = [2]float64{0, 0} }, "Search ended: all available candidates were tested"},
		{"early", testPool(500, 443), func(f *fakeSpeeds, p []PingResult) { f.fallback = [2]float64{0, 0} }, "Search stopped early: recent speed tests were consistently 0.00 MB/s. 480 untested candidate(s) were skipped, not judged unusable"},
		{"manual", testPool(500, 443), func(f *fakeSpeeds, p []PingResult) { f.fallback = [2]float64{0, 0}; f.closeAt = 5 }, "Search stopped by user (Ctrl+C), completed results were kept"},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			f := newFakeSpeeds([2]float64{1, 1})
			c.setup(f, c.pool)
			f.install(t)
			out := captureStdout(t, func() { SpeedTest(f.stop, c.pool) })
			if !strings.Contains(out, c.want) {
				t.Fatalf("missing completion message %q in:\n%s", c.want, out)
			}
			others := 0
			for _, m := range []string{"Search ended:", "Search stopped early:", "Search stopped by user"} {
				if strings.Contains(out, m) {
					others++
				}
			}
			if others != 1 {
				t.Fatalf("exactly one completion reason expected, got %d:\n%s", others, out)
			}
		})
	}
}