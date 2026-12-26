package scanner

import (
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
	GameResultLimit    = 10
	gameCandidateLimit = 40
	gameSamples        = 40
	gameNoUDPScoreCap  = 49
)

var (
	gameInterval   = 150 * time.Millisecond
	gameTCPTimeout = 1 * time.Second
)

type GameResult struct {
	IP       *net.IPAddr
	Port     int
	Sent     int
	Received int
	LossRate float64
	Ping     int
	Jitter   int
	P95      int
	Score    int
	UDP      bool
}

type GameReport struct {
	Results     []GameResult
	Candidates  int
	Tested      int
	Responded   int
	Interrupted bool
}

type gameSample struct {
	rtt time.Duration
	ok  bool
}

type gameProbe func(stopCh <-chan struct{}, pr PingResult) (samples []gameSample, udp bool)

func GameGrade(score int) string {
	switch {
	case score >= 85:
		return "Excellent"
	case score >= 70:
		return "Good"
	case score >= 50:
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

func median(sorted []float64) float64 {
	n := len(sorted)
	if n == 0 {
		return 0
	}
	if n%2 == 1 {
		return sorted[n/2]
	}
	return (sorted[n/2-1] + sorted[n/2]) / 2
}

func gameScore(ping, jitter, p95, lossPercent float64) int {
	penalty := math.Min(35, math.Max(0, ping-50)*0.15)
	penalty += math.Min(30, jitter)
	penalty += math.Min(20, math.Max(0, p95-ping)*0.2)
	penalty += math.Min(60, lossPercent*6)
	return int(math.Round(math.Max(0, 100-penalty)))
}

func analyzeGameSamples(pr PingResult, samples []gameSample, udp bool) GameResult {
	res := GameResult{IP: pr.IP, Port: pr.Port, Sent: len(samples), LossRate: 1, UDP: udp}
	values := make([]float64, 0, len(samples))
	diffSum := 0.0
	previous := 0.0
	for _, s := range samples {
		if !s.ok {
			continue
		}
		v := durationMs(s.rtt)
		if len(values) > 0 {
			diffSum += math.Abs(v - previous)
		}
		previous = v
		values = append(values, v)
	}
	res.Received = len(values)
	if res.Received == 0 {
		return res
	}
	res.LossRate = float64(res.Sent-res.Received) / float64(res.Sent)
	jitter := 0.0
	if res.Received > 1 {
		jitter = diffSum / float64(res.Received-1)
	}
	sort.Float64s(values)
	ping := median(values)
	p95 := percentile(values, 0.95)
	res.Ping = int(math.Round(ping))
	res.Jitter = int(math.Round(jitter))
	res.P95 = int(math.Round(p95))
	res.Score = gameScore(ping, jitter, p95, res.LossRate*100)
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

func capNoUDPScores(results []GameResult) {
	for i := range results {
		if !results[i].UDP && results[i].Score > gameNoUDPScoreCap {
			results[i].Score = gameNoUDPScoreCap
		}
	}
}

func rankGameResults(results []GameResult) {
	sort.SliceStable(results, func(i, j int) bool {
		a, b := results[i], results[j]
		if a.UDP != b.UDP {
			return a.UDP
		}
		if a.Score != b.Score {
			return a.Score > b.Score
		}
		if a.LossRate != b.LossRate {
			return a.LossRate < b.LossRate
		}
		if a.Ping != b.Ping {
			return a.Ping < b.Ping
		}
		return a.Jitter < b.Jitter
	})
}

func runGameSearch(stopCh <-chan struct{}, candidates []PingResult, probe gameProbe, progress func()) GameReport {
	report := GameReport{Candidates: len(candidates)}
	for _, pr := range candidates {
		if stopRequested(stopCh) {
			break
		}
		samples, udp := probe(stopCh, pr)
		if stopRequested(stopCh) {
			break
		}
		report.Tested++
		res := analyzeGameSamples(pr, samples, udp)
		if res.Received > 0 {
			report.Results = append(report.Results, res)
		}
		if progress != nil {
			progress()
		}
	}
	report.Interrupted = stopRequested(stopCh)
	report.Responded = len(report.Results)
	rankGameResults(report.Results)
	return report
}

func tcpGameProbe(stopCh <-chan struct{}, pr PingResult) ([]gameSample, bool) {
	address := net.JoinHostPort(pr.IP.String(), strconv.Itoa(speedPortFor(pr.Port)))
	samples := make([]gameSample, 0, gameSamples)
	for i := 0; i < gameSamples; i++ {
		if stopRequested(stopCh) {
			break
		}
		start := time.Now()
		conn, err := net.DialTimeout("tcp", address, gameTCPTimeout)
		elapsed := time.Since(start)
		if err == nil {
			conn.Close()
		}
		samples = append(samples, gameSample{rtt: elapsed, ok: err == nil})
		if wait := gameInterval - time.Since(start); wait > 0 {
			time.Sleep(wait)
		}
	}
	return samples, false
}

func GameTest(stopCh <-chan struct{}, pingResults []PingResult, useXray bool) GameReport {
	candidates := selectGameCandidates(pingResults, gameCandidateLimit)
	probe := gameProbe(tcpGameProbe)
	method := "TCP"
	if useXray {
		probe = xrayGameProbe
		method = "UDP through Xray"
	}

	color.New(color.FgCyan).Printf("Start game quality test (%s, Candidates: %d, Samples: %d each)\n", method, len(candidates), gameSamples)

	bar := newBar(len(candidates), "     "+strings.Repeat(" ", len(strconv.Itoa(len(pingResults)))), "")
	report := runGameSearch(stopCh, candidates, probe, func() { bar.grow(1, "") })
	if report.Interrupted {
		bar.setTotal(report.Tested)
	}
	bar.done()

	if useXray {
		capNoUDPScores(report.Results)
		rankGameResults(report.Results)
	}

	fmt.Println()
	color.New(color.FgGreen).Printf("Game quality test completed: %d of %d tested candidates responded\n", report.Responded, report.Tested)
	if report.Interrupted {
		color.New(color.FgYellow).Println("Test stopped by user (Ctrl+C), completed results were kept")
	}
	fmt.Println()
	return report
}