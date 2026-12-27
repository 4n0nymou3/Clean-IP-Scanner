package scanner

import (
	"context"
	"fmt"
	"math"
	"net"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/fatih/color"
)

const (
	GameResultLimit     = 10
	GameEligibleScore   = 50
	gameCandidateLimit  = 40
	gameSamples         = 40
	gameDeadAfter       = 8
	gameErrorLimit      = 5
	gameProbeAttempts   = 2
	gameUDPMinReplies   = 4
	gameUDPMaxCleanLoss = 0.05
	gameMinSent         = 32
)

var (
	gameInterval   = 150 * time.Millisecond
	gameTCPTimeout = 1 * time.Second
)

type UDPStatus int

const (
	UDPNotTested UDPStatus = iota
	UDPWorking
	UDPDegraded
	UDPUnsupported
	UDPUnknown
)

type GameMethod string

const (
	GameMethodUDP    GameMethod = "UDP"
	GameMethodTunnel GameMethod = "TCP-tunnel"
	GameMethodTCP    GameMethod = "TCP-direct"
)

type GameResult struct {
	IP       *net.IPAddr
	Port     int
	Sent     int
	Received int
	MissRate float64
	Average  int
	Jitter   int
	P95      int
	Score    int
	Method   GameMethod
	UDP      UDPStatus
	Note     string
}

func (r GameResult) MissLabel() string {
	if r.Method == GameMethodUDP {
		return "Packet loss"
	}
	return "Failure rate"
}

func (r GameResult) Eligible() bool {
	return r.Received > 0 && r.Score >= GameEligibleScore
}

type GameReport struct {
	Results     []GameResult
	NoResponse  []PingResult
	Failed      []PingResult
	NotTested   []PingResult
	Screened    []PingResult
	Candidates  int
	Interrupted bool
	LastError   string
}

func (r GameReport) Complete() bool {
	return !r.Interrupted && len(r.Failed) == 0 && len(r.NotTested) == 0
}

func (r GameReport) Evaluated() int {
	return len(r.Results) + len(r.NoResponse)
}

func (r GameReport) Group(udp bool) []GameResult {
	var group []GameResult
	for _, res := range r.Results {
		if (res.Method == GameMethodUDP) == udp {
			group = append(group, res)
		}
	}
	return group
}

func (r GameReport) Top(udp bool) []GameResult {
	var top []GameResult
	for _, res := range r.Group(udp) {
		if len(top) >= GameResultLimit {
			break
		}
		if res.Eligible() {
			top = append(top, res)
		}
	}
	return top
}

type gameSample struct {
	rtt time.Duration
	ok  bool
}

type gameMeasurement struct {
	samples []gameSample
	method  GameMethod
	udp     UDPStatus
	note    string
}

type gameProbe func(ctx context.Context, pr PingResult) (gameMeasurement, error)

func GameGrade(score int) string {
	switch {
	case score >= 85:
		return "Excellent"
	case score >= 70:
		return "Good"
	case score >= GameEligibleScore:
		return "Fair"
	default:
		return "Poor"
	}
}

func durationMs(d time.Duration) float64 {
	return float64(d) / float64(time.Millisecond)
}

func percentile(sorted []float64, p float64) float64 {
	if len(sorted) == 0 {
		return 0
	}
	idx := int(math.Ceil(p*float64(len(sorted)))) - 1
	if idx < 0 {
		idx = 0
	}
	return sorted[idx]
}

type penaltyPoint struct {
	value   float64
	penalty float64
}

var (
	averagePenalty = []penaltyPoint{{50, 0}, {100, 15}, {200, 35}, {300, 55}, {500, 80}}
	jitterPenalty  = []penaltyPoint{{5, 0}, {15, 15}, {30, 35}, {60, 70}, {100, 90}}
	spikePenalty   = []penaltyPoint{{15, 0}, {50, 15}, {100, 30}, {200, 55}, {400, 75}}
	missPenalty    = []penaltyPoint{{0, 0}, {2.5, 10}, {5, 25}, {10, 55}, {20, 85}, {30, 100}}
)

func interpolatePenalty(value float64, points []penaltyPoint) float64 {
	if value <= points[0].value {
		return points[0].penalty
	}
	for i := 1; i < len(points); i++ {
		if value <= points[i].value {
			from, to := points[i-1], points[i]
			return from.penalty + (value-from.value)/(to.value-from.value)*(to.penalty-from.penalty)
		}
	}
	return points[len(points)-1].penalty
}

func gameScore(average, jitter, p95, missPercent float64) int {
	penalty := interpolatePenalty(average, averagePenalty)
	penalty += interpolatePenalty(jitter, jitterPenalty)
	penalty += interpolatePenalty(math.Max(0, p95-average), spikePenalty)
	penalty += interpolatePenalty(missPercent, missPenalty)
	return int(math.Round(math.Max(0, 100-penalty)))
}

func analyzeGameSamples(pr PingResult, m gameMeasurement) GameResult {
	res := GameResult{IP: pr.IP, Port: pr.Port, Sent: len(m.samples), MissRate: 1, Method: m.method, UDP: m.udp, Note: m.note}
	values := make([]float64, 0, len(m.samples))
	sum, diffSum := 0.0, 0.0
	for _, s := range m.samples {
		if !s.ok {
			continue
		}
		v := durationMs(s.rtt)
		if len(values) > 0 {
			diffSum += math.Abs(v - values[len(values)-1])
		}
		sum += v
		values = append(values, v)
	}
	res.Received = len(values)
	if res.Received == 0 {
		return res
	}
	res.MissRate = float64(res.Sent-res.Received) / float64(res.Sent)
	jitter := 0.0
	if res.Received > 1 {
		jitter = diffSum / float64(res.Received-1)
	}
	average := sum / float64(res.Received)
	sort.Float64s(values)
	p95 := percentile(values, 0.95)
	res.Average = int(math.Round(average))
	res.Jitter = int(math.Round(jitter))
	res.P95 = int(math.Round(p95))
	res.Score = gameScore(average, jitter, p95, res.MissRate*100)
	return res
}

func selectGameCandidates(pingResults []PingResult, limit int) []PingResult {
	sorted := uniquePingResults(pingResults)
	sort.SliceStable(sorted, func(i, j int) bool {
		li, lj := sorted[i].GetLossRate(), sorted[j].GetLossRate()
		if li != lj {
			return li < lj
		}
		return sorted[i].Delay < sorted[j].Delay
	})
	chosen := make([]PingResult, 0, limit)
	var repeated []PingResult
	seen := make(map[string]bool)
	for _, r := range sorted {
		if len(chosen) >= limit {
			return chosen
		}
		key := r.IP.String()
		if seen[key] {
			repeated = append(repeated, r)
			continue
		}
		seen[key] = true
		chosen = append(chosen, r)
	}
	for _, r := range repeated {
		if len(chosen) >= limit {
			break
		}
		chosen = append(chosen, r)
	}
	return chosen
}

func screenedOnly(pingResults, candidates []PingResult) []PingResult {
	selected := make(map[string]bool, len(candidates))
	for _, c := range candidates {
		selected[pingKey(c)] = true
	}
	var rest []PingResult
	for _, r := range uniquePingResults(pingResults) {
		if !selected[pingKey(r)] {
			rest = append(rest, r)
		}
	}
	return rest
}

func rankGameResults(results []GameResult) {
	sort.SliceStable(results, func(i, j int) bool {
		a, b := results[i], results[j]
		if au, bu := a.Method == GameMethodUDP, b.Method == GameMethodUDP; au != bu {
			return au
		}
		if a.Score != b.Score {
			return a.Score > b.Score
		}
		if a.MissRate != b.MissRate {
			return a.MissRate < b.MissRate
		}
		if a.P95 != b.P95 {
			return a.P95 < b.P95
		}
		if a.Jitter != b.Jitter {
			return a.Jitter < b.Jitter
		}
		if a.Average != b.Average {
			return a.Average < b.Average
		}
		return net.JoinHostPort(a.IP.String(), strconv.Itoa(a.Port)) < net.JoinHostPort(b.IP.String(), strconv.Itoa(b.Port))
	})
}

func runGameSearch(ctx context.Context, candidates []PingResult, probe gameProbe, progress func()) GameReport {
	report := GameReport{Candidates: len(candidates)}
	errorStreak := 0
	next := 0
	for ; next < len(candidates); next++ {
		if ctx.Err() != nil || errorStreak >= gameErrorLimit {
			break
		}
		pr := candidates[next]
		var measurement gameMeasurement
		var err error
		for attempt := 0; attempt < gameProbeAttempts; attempt++ {
			measurement, err = probe(ctx, pr)
			if err == nil || ctx.Err() != nil {
				break
			}
		}
		if err != nil {
			if ctx.Err() != nil {
				break
			}
			errorStreak++
			report.Failed = append(report.Failed, pr)
			report.LastError = err.Error()
		} else {
			errorStreak = 0
			res := analyzeGameSamples(pr, measurement)
			if res.Received > 0 {
				report.Results = append(report.Results, res)
			} else {
				report.NoResponse = append(report.NoResponse, pr)
			}
		}
		if progress != nil {
			progress()
		}
	}
	report.NotTested = append(report.NotTested, candidates[next:]...)
	report.Interrupted = ctx.Err() != nil && next < len(candidates)
	rankGameResults(report.Results)
	return report
}

func pause(ctx context.Context, d time.Duration) {
	if d <= 0 {
		return
	}
	timer := time.NewTimer(d)
	defer timer.Stop()
	select {
	case <-ctx.Done():
	case <-timer.C:
	}
}

func sequentialSamples(ctx context.Context, request func() bool) ([]gameSample, error) {
	samples := make([]gameSample, 0, gameSamples)
	successes := 0
	for i := 0; i < gameSamples; i++ {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		start := time.Now()
		ok := request()
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		samples = append(samples, gameSample{rtt: time.Since(start), ok: ok})
		if ok {
			successes++
		}
		if successes == 0 && len(samples) >= gameDeadAfter {
			return nil, nil
		}
		if i < gameSamples-1 {
			pause(ctx, gameInterval-time.Since(start))
		}
	}
	return samples, nil
}

func tcpGameProbe(ctx context.Context, pr PingResult) (gameMeasurement, error) {
	address := net.JoinHostPort(pr.IP.String(), strconv.Itoa(speedPortFor(pr.Port)))
	dialer := net.Dialer{Timeout: gameTCPTimeout}
	samples, err := sequentialSamples(ctx, func() bool {
		conn, err := dialer.DialContext(ctx, "tcp", address)
		if err != nil {
			return false
		}
		conn.Close()
		return true
	})
	return gameMeasurement{samples: samples, method: GameMethodTCP, udp: UDPNotTested}, err
}

func contextFromStop(stopCh <-chan struct{}) (context.Context, context.CancelFunc) {
	ctx, cancel := context.WithCancel(context.Background())
	if stopRequested(stopCh) {
		cancel()
		return ctx, cancel
	}
	go func() {
		select {
		case <-stopCh:
			cancel()
		case <-ctx.Done():
		}
	}()
	return ctx, cancel
}

func GameTest(stopCh <-chan struct{}, pingResults []PingResult, useXray bool) GameReport {
	candidates := selectGameCandidates(pingResults, gameCandidateLimit)
	probe := gameProbe(tcpGameProbe)
	method := "TCP connect"
	if useXray {
		probe = xrayGameProbe
		method = "UDP through Xray, TCP fallback"
	}

	ctx, cancel := contextFromStop(stopCh)
	defer cancel()

	color.New(color.FgCyan).Printf("Start game quality test (%s)\n", method)
	color.New(color.FgCyan).Printf("Candidates: %d, Samples: %d each\n", len(candidates), gameSamples)

	bar := newBar(len(candidates), "     "+strings.Repeat(" ", len(strconv.Itoa(len(pingResults)))), "")
	done := 0
	report := runGameSearch(ctx, candidates, probe, func() {
		done++
		bar.grow(1, "")
	})
	report.Screened = screenedOnly(pingResults, candidates)
	if done < len(candidates) {
		bar.setTotal(done)
	}
	bar.done()

	fmt.Println()
	color.New(color.FgGreen).Printf("Game quality test: %d of %d evaluated candidates responded\n", len(report.Results), report.Evaluated())
	if report.Interrupted {
		color.New(color.FgYellow).Printf("Stopped by user (Ctrl+C), %d candidates not tested\n", len(report.NotTested))
	}
	if len(report.Failed) > 0 {
		color.New(color.FgYellow).Printf("%d candidates could not be tested (local error)\n", len(report.Failed))
		color.New(color.FgYellow).Println("Last error: " + report.LastError)
		if !report.Interrupted && len(report.NotTested) > 0 {
			color.New(color.FgYellow).Printf("Stopped after %d errors in a row\n", gameErrorLimit)
		}
	}
	fmt.Println()
	return report
}