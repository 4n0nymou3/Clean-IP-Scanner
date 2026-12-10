package scanner

import (
	"fmt"
	"net"
	"strconv"
	"sync"
	"testing"
	"time"
)

func mbps(v float64) float64 {
	return v * 1024 * 1024
}

func testPing(i, port int) PingResult {
	return PingResult{
		IP:       &net.IPAddr{IP: net.IPv4(10, 1, byte(i/250), byte(i%250+1))},
		Port:     port,
		Sended:   4,
		Received: 4,
		Delay:    time.Duration(10+i) * time.Millisecond,
	}
}

func testPool(n, port int) []PingResult {
	pool := make([]PingResult, n)
	for i := range pool {
		pool[i] = testPing(i, port)
	}
	return pool
}

func keyOf(pr PingResult) string {
	return net.JoinHostPort(pr.IP.String(), strconv.Itoa(pr.Port))
}

type fakeSpeeds struct {
	mu        sync.Mutex
	speeds    map[string][2]float64
	fallback  [2]float64
	calls     []string
	uploads   []string
	closeAt   int
	stop      chan struct{}
	stopClose sync.Once
}

func newFakeSpeeds(fallback [2]float64) *fakeSpeeds {
	return &fakeSpeeds{speeds: map[string][2]float64{}, fallback: fallback, stop: make(chan struct{})}
}

func (f *fakeSpeeds) set(pr PingResult, download, upload float64) {
	f.speeds[keyOf(pr)] = [2]float64{download, upload}
}

func (f *fakeSpeeds) lookup(key string) [2]float64 {
	if v, ok := f.speeds[key]; ok {
		return v
	}
	return f.fallback
}

func (f *fakeSpeeds) probe(pr PingResult) (float64, float64) {
	f.mu.Lock()
	defer f.mu.Unlock()
	key := keyOf(pr)
	f.calls = append(f.calls, key)
	v := f.lookup(key)
	if f.closeAt > 0 && len(f.calls) >= f.closeAt {
		f.stopClose.Do(func() { close(f.stop) })
	}
	return mbps(v[0]), mbps(v[1])
}

func (f *fakeSpeeds) install(t *testing.T) {
	t.Helper()
	oldDown, oldUp := speedDownload, speedUpload
	speedDownload = func(ip *net.IPAddr, port int) float64 {
		f.mu.Lock()
		defer f.mu.Unlock()
		key := net.JoinHostPort(ip.String(), strconv.Itoa(port))
		f.calls = append(f.calls, key)
		if f.closeAt > 0 && len(f.calls) >= f.closeAt {
			f.stopClose.Do(func() { close(f.stop) })
		}
		return mbps(f.lookup(key)[0])
	}
	speedUpload = func(ip *net.IPAddr, port int) float64 {
		f.mu.Lock()
		defer f.mu.Unlock()
		key := net.JoinHostPort(ip.String(), strconv.Itoa(port))
		f.uploads = append(f.uploads, key)
		return mbps(f.lookup(key)[1])
	}
	t.Cleanup(func() {
		speedDownload, speedUpload = oldDown, oldUp
	})
}

func setPorts(t *testing.T, ports ...int) {
	t.Helper()
	SetPorts(ports)
	t.Cleanup(func() { SetPorts(nil) })
}

func assertNoDuplicates(t *testing.T, keys []string) {
	t.Helper()
	seen := map[string]bool{}
	for _, k := range keys {
		if seen[k] {
			t.Fatalf("candidate %s was tested more than once", k)
		}
		seen[k] = true
	}
}

func resultKeys(results []IPResult) []string {
	keys := make([]string, len(results))
	for i, r := range results {
		keys[i] = net.JoinHostPort(r.IP.String(), strconv.Itoa(r.Port))
	}
	return keys
}

func countZero(results []IPResult) int {
	n := 0
	for _, r := range results {
		if r.BothSpeedsZero() {
			n++
		}
	}
	return n
}

func TestFormatSpeedMBMatchesDisplayedPrecision(t *testing.T) {
	cases := map[float64]string{
		0:               "0.00",
		1:               "0.00",
		mbps(0.004):     "0.00",
		mbps(0.0049):    "0.00",
		mbps(0.006):     "0.01",
		mbps(1.234):     "1.23",
		mbps(12.3456):   "12.35",
		mbps(0.00999):   "0.01",
		mbps(0.000001):  "0.00",
		mbps(100):       "100.00",
		mbps(0.0149999): "0.01",
	}
	for in, want := range cases {
		if got := FormatSpeedMB(in); got != want {
			t.Errorf("FormatSpeedMB(%v) = %s, want %s", in, got, want)
		}
		if IsZeroSpeed(in) != (want == "0.00") {
			t.Errorf("IsZeroSpeed(%v) disagrees with displayed %s", in, want)
		}
	}
}

func TestIsZeroSpeedAlwaysFollowsDisplayedText(t *testing.T) {
	for v := 0.0; v < mbps(0.02); v += 137.3 {
		shown := fmt.Sprintf("%.2f", v/1024/1024)
		if IsZeroSpeed(v) != (shown == "0.00") {
			t.Fatalf("value %v shown as %s but IsZeroSpeed=%v", v, shown, IsZeroSpeed(v))
		}
	}
}

func TestBothSpeedsZeroRequiresBothDisplayedZero(t *testing.T) {
	cases := []struct {
		dl, ul float64
		want   bool
	}{
		{0, 0, true},
		{mbps(0.004), mbps(0.003), true},
		{1, 1, true},
		{0, mbps(0.5), false},
		{mbps(0.5), 0, false},
		{mbps(0.5), mbps(0.5), false},
		{mbps(0.004), mbps(0.02), false},
	}
	for _, c := range cases {
		r := IPResult{DownloadSpeed: c.dl, UploadSpeed: c.ul}
		if r.BothSpeedsZero() != c.want {
			t.Errorf("dl=%v ul=%v: got %v want %v", c.dl, c.ul, r.BothSpeedsZero(), c.want)
		}
	}
}

func TestAllInitialCandidatesAcceptableNoExtraTests(t *testing.T) {
	pool := testPool(50, 443)
	f := newFakeSpeeds([2]float64{1, 0.5})
	out := adaptiveSpeedSearch(nil, pool, 10, f.probe, nil)
	if len(f.calls) != 10 || out.Tested != 10 {
		t.Fatalf("expected exactly 10 candidates tested, got calls=%d tested=%d", len(f.calls), out.Tested)
	}
	if len(out.Results) != 10 || countZero(out.Results) != 0 {
		t.Fatalf("expected 10 acceptable results, got %d (zero=%d)", len(out.Results), countZero(out.Results))
	}
	assertNoDuplicates(t, f.calls)
}

func TestDoubleZeroReplacedBySubsequentCandidates(t *testing.T) {
	pool := testPool(40, 443)
	f := newFakeSpeeds([2]float64{2, 1})
	for _, i := range []int{2, 5, 7} {
		f.set(pool[i], 0, 0)
	}
	out := adaptiveSpeedSearch(nil, pool, 10, f.probe, nil)
	if out.Tested != 13 {
		t.Fatalf("expected 13 candidates tested, got %d", out.Tested)
	}
	if len(out.Results) != 10 || countZero(out.Results) != 0 {
		t.Fatalf("expected 10 acceptable results, got %d with %d zero", len(out.Results), countZero(out.Results))
	}
	got := map[string]bool{}
	for _, k := range resultKeys(out.Results) {
		got[k] = true
	}
	for _, i := range []int{2, 5, 7} {
		if got[keyOf(pool[i])] {
			t.Errorf("double-zero candidate %d must have been replaced", i)
		}
	}
	for _, i := range []int{10, 11, 12} {
		if !got[keyOf(pool[i])] {
			t.Errorf("replacement candidate %d missing from results", i)
		}
	}
	assertNoDuplicates(t, f.calls)
}

func TestReplacementThatIsAlsoDoubleZeroDoesNotDisplace(t *testing.T) {
	pool := testPool(40, 443)
	f := newFakeSpeeds([2]float64{2, 1})
	for _, i := range []int{1, 4, 10, 12} {
		f.set(pool[i], 0, 0)
	}
	out := adaptiveSpeedSearch(nil, pool, 10, f.probe, nil)
	if out.Tested != 14 {
		t.Fatalf("expected 14 candidates tested, got %d", out.Tested)
	}
	if len(out.Results) != 10 || countZero(out.Results) != 0 {
		t.Fatalf("expected 10 acceptable results, got %d with %d zero", len(out.Results), countZero(out.Results))
	}
}

func TestZeroDownloadWithUploadIsAcceptable(t *testing.T) {
	pool := testPool(30, 443)
	f := newFakeSpeeds([2]float64{0, 0.8})
	out := adaptiveSpeedSearch(nil, pool, 10, f.probe, nil)
	if out.Tested != 10 || len(out.Results) != 10 || countZero(out.Results) != 0 {
		t.Fatalf("zero download with non-zero upload must be accepted: tested=%d results=%d zero=%d", out.Tested, len(out.Results), countZero(out.Results))
	}
}

func TestZeroUploadWithDownloadIsAcceptable(t *testing.T) {
	pool := testPool(30, 443)
	f := newFakeSpeeds([2]float64{0.8, 0})
	out := adaptiveSpeedSearch(nil, pool, 10, f.probe, nil)
	if out.Tested != 10 || len(out.Results) != 10 || countZero(out.Results) != 0 {
		t.Fatalf("non-zero download with zero upload must be accepted: tested=%d results=%d zero=%d", out.Tested, len(out.Results), countZero(out.Results))
	}
}

func TestEveryCandidateZeroExhaustsPoolAndReturnsFallback(t *testing.T) {
	pool := testPool(15, 443)
	f := newFakeSpeeds([2]float64{0, 0})
	out := adaptiveSpeedSearch(nil, pool, 10, f.probe, nil)
	if out.Tested != 15 || len(f.calls) != 15 {
		t.Fatalf("every candidate must be tried, tested=%d calls=%d", out.Tested, len(f.calls))
	}
	if len(out.Results) != 10 || countZero(out.Results) != 10 {
		t.Fatalf("expected 10 fallback results, got %d (zero=%d)", len(out.Results), countZero(out.Results))
	}
	for i, r := range out.Results {
		if keyOf(PingResult{IP: r.IP, Port: r.Port}) != keyOf(pool[i]) {
			t.Fatalf("fallback %d must keep original candidate priority", i)
		}
	}
	assertNoDuplicates(t, f.calls)
}

func TestFewerThanTenCandidatesAllZeroAreAllKept(t *testing.T) {
	for _, n := range []int{1, 4, 9, 10} {
		pool := testPool(n, 443)
		f := newFakeSpeeds([2]float64{0, 0})
		out := adaptiveSpeedSearch(nil, pool, 10, f.probe, nil)
		if len(out.Results) != n || out.Tested != n {
			t.Fatalf("n=%d: expected %d results, got %d (tested %d)", n, n, len(out.Results), out.Tested)
		}
		for i, r := range out.Results {
			if keyOf(PingResult{IP: r.IP, Port: r.Port}) != keyOf(pool[i]) {
				t.Fatalf("n=%d: result %d out of order", n, i)
			}
		}
	}
}

func TestMixedResultsWhenTooFewAcceptableExist(t *testing.T) {
	pool := testPool(30, 443)
	f := newFakeSpeeds([2]float64{0, 0})
	for _, i := range []int{0, 1, 2, 3, 4} {
		f.set(pool[i], 1+float64(i)/10, 0.5)
	}
	for _, i := range []int{5, 6, 7, 8, 9} {
		f.set(pool[i], 0, 0)
	}
	f.set(pool[14], 3, 3)
	f.set(pool[22], 0, 0.7)
	out := adaptiveSpeedSearch(nil, pool, 10, f.probe, nil)
	if out.Tested != 30 {
		t.Fatalf("pool must be exhausted, tested=%d", out.Tested)
	}
	if len(out.Results) != 10 {
		t.Fatalf("expected 10 results, got %d", len(out.Results))
	}
	if countZero(out.Results) != 3 || out.Acceptable != 7 {
		t.Fatalf("expected 7 acceptable + 3 fallback, got acceptable=%d zero=%d", out.Acceptable, countZero(out.Results))
	}
	for i, r := range out.Results {
		if i < 7 && r.BothSpeedsZero() {
			t.Fatalf("fallback entry at position %d ranks above an acceptable one", i)
		}
		if i >= 7 && !r.BothSpeedsZero() {
			t.Fatalf("acceptable entry at position %d after fallbacks", i)
		}
	}
	wantFallback := []string{keyOf(pool[5]), keyOf(pool[6]), keyOf(pool[7])}
	keys := resultKeys(out.Results)
	for i, w := range wantFallback {
		if keys[7+i] != w {
			t.Fatalf("fallback %d = %s, want %s (original priority)", i, keys[7+i], w)
		}
	}
}

func TestTinyPositiveSpeedCountsAsZero(t *testing.T) {
	pool := testPool(30, 443)
	f := newFakeSpeeds([2]float64{1, 1})
	f.set(pool[3], 0.004, 0.003)
	f.set(pool[6], 1.0/1024/1024, 0)
	out := adaptiveSpeedSearch(nil, pool, 10, f.probe, nil)
	if out.Tested != 12 {
		t.Fatalf("candidates showing 0.00/0.00 must be replaced, tested=%d", out.Tested)
	}
	if countZero(out.Results) != 0 || len(out.Results) != 10 {
		t.Fatalf("expected 10 acceptable results, got %d (zero=%d)", len(out.Results), countZero(out.Results))
	}
}

func TestTinyPositiveSpeedStillUsedAsFallback(t *testing.T) {
	pool := testPool(3, 443)
	f := newFakeSpeeds([2]float64{0.001, 0.002})
	out := adaptiveSpeedSearch(nil, pool, 10, f.probe, nil)
	if len(out.Results) != 3 || countZero(out.Results) != 3 {
		t.Fatalf("tiny-speed results must be kept as fallback, got %d (zero=%d)", len(out.Results), countZero(out.Results))
	}
	for _, r := range out.Results {
		if r.DownloadSpeed == 0 {
			t.Fatalf("actual measurement must be preserved, not rewritten to zero")
		}
	}
}

func TestRankingKeepsCombinedSpeedOrderAndCandidateOrderOnTies(t *testing.T) {
	pool := testPool(12, 443)
	f := newFakeSpeeds([2]float64{1, 1})
	f.set(pool[0], 1, 1)
	f.set(pool[1], 5, 0)
	f.set(pool[2], 0, 3)
	f.set(pool[3], 1, 1)
	f.set(pool[4], 0, 0)
	f.set(pool[5], 4, 4)
	out := adaptiveSpeedSearch(nil, pool, 10, f.probe, nil)
	for i := 1; i < out.Acceptable; i++ {
		prev := out.Results[i-1].DownloadSpeed + out.Results[i-1].UploadSpeed
		cur := out.Results[i].DownloadSpeed + out.Results[i].UploadSpeed
		if cur > prev {
			t.Fatalf("results not sorted by combined speed at %d", i)
		}
	}
	if keyOf(PingResult{IP: out.Results[0].IP, Port: out.Results[0].Port}) != keyOf(pool[5]) {
		t.Fatalf("best combined speed must rank first")
	}
	keys := resultKeys(out.Results)
	idx := map[string]int{}
	for i, k := range keys {
		idx[k] = i
	}
	if idx[keyOf(pool[0])] > idx[keyOf(pool[3])] {
		t.Fatalf("equal combined speeds must keep candidate order")
	}
}

func TestInterruptDuringAdaptiveSearchKeepsCompletedResults(t *testing.T) {
	pool := testPool(40, 443)
	f := newFakeSpeeds([2]float64{2, 1})
	for _, i := range []int{1, 3, 8, 10, 11} {
		f.set(pool[i], 0, 0)
	}
	f.closeAt = 12
	out := adaptiveSpeedSearch(f.stop, pool, 10, f.probe, nil)
	if out.Tested != 12 || len(f.calls) != 12 {
		t.Fatalf("no candidate may start after the interrupt, tested=%d calls=%d", out.Tested, len(f.calls))
	}
	tested := map[string]bool{}
	for _, k := range f.calls {
		tested[k] = true
	}
	for _, k := range resultKeys(out.Results) {
		if !tested[k] {
			t.Fatalf("untested candidate %s appeared in the results", k)
		}
	}
	if out.Acceptable != 7 || len(out.Results) != 10 || countZero(out.Results) != 3 {
		t.Fatalf("expected 7 acceptable + 3 fallback after interrupt, got acceptable=%d total=%d zero=%d", out.Acceptable, len(out.Results), countZero(out.Results))
	}
}

func TestInterruptBeforeAnyTestReturnsNothingFabricated(t *testing.T) {
	pool := testPool(20, 443)
	f := newFakeSpeeds([2]float64{0, 0})
	close(f.stop)
	out := adaptiveSpeedSearch(f.stop, pool, 10, f.probe, nil)
	if len(out.Results) != 0 || out.Tested != 0 || len(f.calls) != 0 {
		t.Fatalf("untested candidates must never be reported, got %d results", len(out.Results))
	}
}

func TestInterruptKeepsOnlyCompletedZeroResults(t *testing.T) {
	pool := testPool(20, 443)
	f := newFakeSpeeds([2]float64{0, 0})
	f.closeAt = 3
	out := adaptiveSpeedSearch(f.stop, pool, 10, f.probe, nil)
	if len(out.Results) != 3 || countZero(out.Results) != 3 {
		t.Fatalf("completed zero results must be preserved, got %d", len(out.Results))
	}
}

func TestDuplicatePingEntriesAreTestedOnce(t *testing.T) {
	base := testPool(15, 443)
	pool := append([]PingResult{}, base...)
	pool = append(pool, base[2], base[7], base[14])
	f := newFakeSpeeds([2]float64{0, 0})
	out := adaptiveSpeedSearch(nil, orderedSpeedCandidates(pool), 10, f.probe, nil)
	assertNoDuplicates(t, f.calls)
	assertNoDuplicates(t, resultKeys(out.Results))
	if out.Tested != 15 {
		t.Fatalf("expected 15 unique candidates tested, got %d", out.Tested)
	}
}

func TestSameIPOnDifferentPortsAreDistinctCandidates(t *testing.T) {
	a := testPing(1, 443)
	b := testPing(1, 8443)
	if len(uniquePingResults([]PingResult{a, b, a, b})) != 2 {
		t.Fatalf("IP:Port pairs with different ports must stay distinct")
	}
}

func TestSingleDefaultPortKeepsLatencyOrder(t *testing.T) {
	pool := testPool(25, 443)
	ordered := orderedSpeedCandidates(pool)
	if len(ordered) != len(pool) {
		t.Fatalf("expected all %d candidates, got %d", len(pool), len(ordered))
	}
	for i := range pool {
		if keyOf(ordered[i]) != keyOf(pool[i]) {
			t.Fatalf("single-port order changed at %d", i)
		}
	}
}

func multiPortPool() []PingResult {
	var pool []PingResult
	ports := []int{80, 443, 8443, 8080}
	for i := 0; i < 8; i++ {
		for _, p := range ports {
			if (i+p)%3 == 0 {
				continue
			}
			pool = append(pool, testPing(i, p))
		}
	}
	return pool
}

func TestMultiPortInitialTenMatchOriginalSelection(t *testing.T) {
	setPorts(t, 80, 443, 8443, 8080)
	pool := multiPortPool()
	original := selectSpeedCandidates(pool, 10)
	ordered := orderedSpeedCandidates(pool)
	if len(ordered) != len(pool) {
		t.Fatalf("every unique pair must stay reachable, got %d of %d", len(ordered), len(pool))
	}
	for i := range original {
		if keyOf(original[i]) != keyOf(ordered[i]) {
			t.Fatalf("initial candidate %d changed: %s vs %s", i, keyOf(original[i]), keyOf(ordered[i]))
		}
	}
}

func TestMultiPortKeepsTLSAndUniqueIPPriorityForReplacements(t *testing.T) {
	setPorts(t, 80, 443, 8443, 8080)
	pool := multiPortPool()
	ordered := orderedSpeedCandidates(pool)
	uniqueIPs := map[string]bool{}
	for _, r := range pool {
		uniqueIPs[r.IP.String()] = true
	}
	seen := map[string]bool{}
	firstRepeat := len(ordered)
	for i, r := range ordered {
		if seen[r.IP.String()] {
			firstRepeat = i
			break
		}
		seen[r.IP.String()] = true
	}
	if firstRepeat != len(uniqueIPs) {
		t.Fatalf("every unique IP must be offered before any extra port: first repeat at %d, unique IPs %d", firstRepeat, len(uniqueIPs))
	}
	sawNonTLS := false
	for i := 0; i < firstRepeat; i++ {
		tls := speedPortUsesTLS(ordered[i].Port)
		if !tls {
			sawNonTLS = true
		} else if sawNonTLS {
			t.Fatalf("TLS-capable port offered after a non-TLS one at position %d among unique IPs", i)
		}
	}
	assertNoDuplicates(t, func() []string {
		keys := make([]string, len(ordered))
		for i, r := range ordered {
			keys[i] = keyOf(r)
		}
		return keys
	}())
}

func TestMultiPortAdaptiveSearchFollowsCandidateOrderWithoutRepeats(t *testing.T) {
	setPorts(t, 80, 443, 8443, 8080)
	pool := multiPortPool()
	candidates := orderedSpeedCandidates(pool)
	f := newFakeSpeeds([2]float64{0, 0})
	for _, i := range []int{3, 12, 14} {
		f.set(candidates[i], 1, 1)
	}
	out := adaptiveSpeedSearch(nil, candidates, 10, f.probe, nil)
	assertNoDuplicates(t, f.calls)
	for i, k := range f.calls {
		if k != keyOf(candidates[i]) {
			t.Fatalf("call %d tested %s but candidate order says %s", i, k, keyOf(candidates[i]))
		}
	}
	if out.Tested != len(candidates) {
		t.Fatalf("with fewer than 10 acceptable the whole pool is searched, tested=%d of %d", out.Tested, len(candidates))
	}
	if out.Acceptable != 3 || len(out.Results) != 10 || countZero(out.Results) != 7 {
		t.Fatalf("unexpected mix: acceptable=%d total=%d zero=%d", out.Acceptable, len(out.Results), countZero(out.Results))
	}
}

func resultSignature(results []IPResult) []string {
	sig := make([]string, len(results))
	for i, r := range results {
		sig[i] = fmt.Sprintf("%s|%s|%s", net.JoinHostPort(r.IP.String(), strconv.Itoa(r.Port)), FormatSpeedMB(r.DownloadSpeed), FormatSpeedMB(r.UploadSpeed))
	}
	return sig
}

func TestNormalAndXrayModesBehaveIdentically(t *testing.T) {
	scenarios := map[string]func(pool []PingResult, f *fakeSpeeds){
		"all good": func(pool []PingResult, f *fakeSpeeds) {},
		"some zero replaced": func(pool []PingResult, f *fakeSpeeds) {
			for _, i := range []int{0, 4, 9} {
				f.set(pool[i], 0, 0)
			}
		},
		"one sided": func(pool []PingResult, f *fakeSpeeds) {
			for i := 0; i < 10; i++ {
				f.set(pool[i], float64(i%2), float64((i+1)%2))
			}
		},
		"all zero": func(pool []PingResult, f *fakeSpeeds) {
			f.fallback = [2]float64{0, 0}
		},
		"sparse": func(pool []PingResult, f *fakeSpeeds) {
			f.fallback = [2]float64{0, 0}
			f.set(pool[11], 2, 2)
			f.set(pool[17], 0, 1)
		},
	}
	for name, setup := range scenarios {
		t.Run(name, func(t *testing.T) {
			pool := testPool(30, 443)
			fn := newFakeSpeeds([2]float64{1.5, 0.5})
			setup(pool, fn)
			fn.install(t)
			normal := SpeedTest(nil, pool).Results
			normalCalls := append([]string{}, fn.calls...)

			fx := newFakeSpeeds([2]float64{1.5, 0.5})
			setup(pool, fx)
			fx.install(t)
			xray := SpeedTestViaXray(nil, pool).Results

			ns, xs := resultSignature(normal), resultSignature(xray)
			if fmt.Sprint(ns) != fmt.Sprint(xs) {
				t.Fatalf("modes diverge:\nnormal %v\nxray   %v", ns, xs)
			}
			if fmt.Sprint(normalCalls) != fmt.Sprint(fx.calls) {
				t.Fatalf("modes tested different candidates")
			}
			assertNoDuplicates(t, fx.calls)
			if len(fx.calls) != len(fx.uploads) {
				t.Fatalf("every tested candidate needs both a download and an upload test")
			}
		})
	}
}

func TestSpeedPhaseStopsAtTenInBothModes(t *testing.T) {
	for name, run := range map[string]func([]PingResult) []IPResult{
		"normal": func(p []PingResult) []IPResult { return SpeedTest(nil, p).Results },
		"xray":   func(p []PingResult) []IPResult { return SpeedTestViaXray(nil, p).Results },
	} {
		t.Run(name, func(t *testing.T) {
			f := newFakeSpeeds([2]float64{1, 1})
			f.install(t)
			results := run(testPool(500, 443))
			if len(results) != 10 || len(f.calls) != 10 {
				t.Fatalf("expected exactly 10 tests, got results=%d calls=%d", len(results), len(f.calls))
			}
		})
	}
}

func TestSpeedPhaseUsesScanPortInMultiPortMode(t *testing.T) {
	setPorts(t, 443, 8443)
	pool := []PingResult{testPing(1, 443), testPing(1, 8443), testPing(2, 8443)}
	f := newFakeSpeeds([2]float64{1, 1})
	f.install(t)
	results := SpeedTest(nil, pool).Results
	if len(results) != 3 {
		t.Fatalf("expected 3 results, got %d", len(results))
	}
	for _, k := range f.calls {
		_, port, _ := net.SplitHostPort(k)
		if port != "443" && port != "8443" {
			t.Fatalf("unexpected speed-test port %s", port)
		}
	}
	assertNoDuplicates(t, f.calls)
}

func TestSpeedPhaseInterruptedKeepsCompletedAndSkipsUntested(t *testing.T) {
	for name, run := range map[string]func(<-chan struct{}, []PingResult) SpeedReport{
		"normal": SpeedTest,
		"xray":   SpeedTestViaXray,
	} {
		t.Run(name, func(t *testing.T) {
			pool := testPool(40, 443)
			f := newFakeSpeeds([2]float64{1, 1})
			for _, i := range []int{0, 1, 2} {
				f.set(pool[i], 0, 0)
			}
			f.closeAt = 11
			f.install(t)
			results := run(f.stop, pool).Results
			if len(f.calls) != 11 {
				t.Fatalf("expected 11 candidates tested before the interrupt, got %d", len(f.calls))
			}
			if len(results) != 10 {
				t.Fatalf("expected 10 results (8 acceptable + 2 fallback), got %d", len(results))
			}
			if countZero(results) != 2 {
				t.Fatalf("expected 2 fallback entries, got %d", countZero(results))
			}
		})
	}
}

func TestSmallResponsivePoolAfterInterruptedDiscovery(t *testing.T) {
	ln, err := net.Listen("tcp4", "0.0.0.0:0")
	if err != nil {
		t.Skip("cannot listen on loopback")
	}
	defer ln.Close()
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			c.Close()
		}
	}()
	port := ln.Addr().(*net.TCPAddr).Port
	setPorts(t, port)

	ips := make([]CompactIP, 4)
	for i := range ips {
		ips[i] = compactFromNetIP(net.IPv4(127, 0, 0, byte(i+1)))
	}
	stop := make(chan struct{})
	close(stop)
	partial := PingIPs(stop, ips, nil, nil)
	if len(partial) > len(ips) {
		t.Fatalf("interrupted discovery returned more entries than scanned")
	}

	full := PingIPs(make(chan struct{}), ips, nil, nil)
	if len(full) != 4 {
		t.Fatalf("expected 4 responsive loopback IPs, got %d", len(full))
	}

	f := newFakeSpeeds([2]float64{0, 0})
	f.install(t)
	results := SpeedTest(nil, full).Results
	if len(results) != 4 || countZero(results) != 4 {
		t.Fatalf("all 4 tested candidates must be returned even with zero speeds, got %d", len(results))
	}
	if len(f.calls) != 4 {
		t.Fatalf("expected 4 tests, got %d", len(f.calls))
	}

	results = SpeedTest(nil, partial).Results
	if len(results) != len(partial) {
		t.Fatalf("results (%d) must match the %d candidates actually available", len(results), len(partial))
	}
}

func TestProgressCallbackNeverClaimsUntestedWork(t *testing.T) {
	pool := testPool(20, 443)
	f := newFakeSpeeds([2]float64{0, 0})
	f.set(pool[0], 1, 1)
	last := 0
	adaptiveSpeedSearch(nil, pool, 10, f.probe, func(tested, acceptable int) {
		if tested != last+1 {
			t.Fatalf("progress must advance one tested candidate at a time, got %d after %d", tested, last)
		}
		last = tested
		if acceptable > tested {
			t.Fatalf("acceptable (%d) cannot exceed tested (%d)", acceptable, tested)
		}
	})
	if last != 20 {
		t.Fatalf("expected progress for all 20 candidates, got %d", last)
	}
}