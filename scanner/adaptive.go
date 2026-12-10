package scanner

import (
	"fmt"
	"math"
	"net"
	"sort"
	"strconv"
	"strings"

	"github.com/fatih/color"
)

type speedProbe func(pr PingResult) (download, upload float64)

type speedHeader func(number, candidates int) string

type rankedSpeedResult struct {
	result IPResult
	order  int
}

type StopReason int

const (
	StopTargetReached StopReason = iota
	StopPoolExhausted
	StopSustainedFailure
	StopLowSuccessRate
	StopInterrupted
)

func (r StopReason) Interrupted() bool {
	return r == StopInterrupted
}

func (r StopReason) AutomaticEarlyStop() bool {
	return r == StopSustainedFailure || r == StopLowSuccessRate
}

func (r StopReason) CompletesScan() bool {
	return r == StopTargetReached || r == StopPoolExhausted
}

const (
	failureCreditBase       = 20
	failureCreditPerSuccess = 10
	failureCreditCap        = 40
)

type SpeedReport struct {
	Results       []IPResult
	Reason        StopReason
	Candidates    int
	Tested        int
	Acceptable    int
	Fallback      int
	FailureStreak int
}

func (r SpeedReport) Untested() int {
	return r.Candidates - r.Tested
}

type failureBudget struct {
	credit int
	streak int
}

func newFailureBudget() failureBudget {
	return failureBudget{credit: failureCreditBase}
}

func (b *failureBudget) record(acceptable bool) {
	if acceptable {
		b.streak = 0
		b.credit += failureCreditPerSuccess
		if b.credit > failureCreditCap {
			b.credit = failureCreditCap
		}
		return
	}
	b.streak++
	b.credit--
}

func (b failureBudget) exhausted() bool {
	return b.credit <= 0
}

func (b failureBudget) reason() StopReason {
	if b.streak >= failureCreditBase {
		return StopSustainedFailure
	}
	return StopLowSuccessRate
}

func sanitizeSpeed(v float64) float64 {
	if math.IsNaN(v) || math.IsInf(v, 0) || v < 0 {
		return 0
	}
	return v
}

func FormatSpeedMB(bytesPerSec float64) string {
	return fmt.Sprintf("%.2f", bytesPerSec/1024/1024)
}

func IsZeroSpeed(bytesPerSec float64) bool {
	shown := FormatSpeedMB(bytesPerSec)
	return shown == "0.00" || shown == "-0.00"
}

func (r IPResult) BothSpeedsZero() bool {
	return IsZeroSpeed(r.DownloadSpeed) && IsZeroSpeed(r.UploadSpeed)
}

func pingKey(r PingResult) string {
	return net.JoinHostPort(r.IP.String(), strconv.Itoa(r.Port))
}

func uniquePingResults(in []PingResult) []PingResult {
	seen := make(map[string]bool, len(in))
	out := make([]PingResult, 0, len(in))
	for _, r := range in {
		key := pingKey(r)
		if seen[key] {
			continue
		}
		seen[key] = true
		out = append(out, r)
	}
	return out
}

func orderedSpeedCandidates(pingResults []PingResult) []PingResult {
	unique := uniquePingResults(pingResults)
	return selectSpeedCandidates(unique, len(unique))
}

func stopRequested(stopCh <-chan struct{}) bool {
	select {
	case <-stopCh:
		return true
	default:
		return false
	}
}

func adaptiveSpeedSearch(stopCh <-chan struct{}, candidates []PingResult, target int, probe speedProbe, progress func(tested, acceptable int)) SpeedReport {
	var acceptable, fallback []rankedSpeedResult
	tested := 0
	reason := StopPoolExhausted
	budget := newFailureBudget()

	for i, pr := range candidates {
		if stopRequested(stopCh) {
			reason = StopInterrupted
			break
		}
		download, upload := probe(pr)
		tested++
		res := IPResult{
			IP:            pr.IP,
			Port:          pr.Port,
			Sended:        pr.Sended,
			Received:      pr.Received,
			LossRate:      pr.GetLossRate(),
			Delay:         int(pr.Delay.Milliseconds()),
			DownloadSpeed: sanitizeSpeed(download),
			UploadSpeed:   sanitizeSpeed(upload),
		}
		usable := !res.BothSpeedsZero()
		if usable {
			acceptable = append(acceptable, rankedSpeedResult{result: res, order: i})
		} else if len(fallback) < target {
			fallback = append(fallback, rankedSpeedResult{result: res, order: i})
		}
		budget.record(usable)
		if progress != nil {
			progress(tested, len(acceptable))
		}
		if stopRequested(stopCh) {
			reason = StopInterrupted
			break
		}
		if len(acceptable) >= target {
			reason = StopTargetReached
			break
		}
		if i == len(candidates)-1 {
			break
		}
		if budget.exhausted() {
			reason = budget.reason()
			break
		}
	}

	sort.SliceStable(acceptable, func(a, b int) bool {
		sa := acceptable[a].result.DownloadSpeed + acceptable[a].result.UploadSpeed
		sb := acceptable[b].result.DownloadSpeed + acceptable[b].result.UploadSpeed
		if sa != sb {
			return sa > sb
		}
		return acceptable[a].order < acceptable[b].order
	})

	results := make([]IPResult, 0, target)
	for _, e := range acceptable {
		results = append(results, e.result)
	}
	for _, e := range fallback {
		if len(results) >= target {
			break
		}
		results = append(results, e.result)
	}

	fallbackShown := 0
	for _, r := range results {
		if r.BothSpeedsZero() {
			fallbackShown++
		}
	}

	return SpeedReport{
		Results:       results,
		Reason:        reason,
		Candidates:    len(candidates),
		Tested:        tested,
		Acceptable:    len(acceptable),
		Fallback:      fallbackShown,
		FailureStreak: budget.streak,
	}
}

func progressTotal(tested, acceptable, target, candidates int) int {
	missing := target - acceptable
	if remaining := candidates - tested; missing > remaining {
		missing = remaining
	}
	if missing < 0 {
		missing = 0
	}
	return tested + missing
}

func runSpeedPhase(stopCh <-chan struct{}, pingResults []PingResult, target int, header speedHeader, completed string, probe speedProbe) SpeedReport {
	candidates := orderedSpeedCandidates(pingResults)
	number := target
	if len(candidates) < number {
		number = len(candidates)
	}

	barPadding := "     " + strings.Repeat(" ", len(strconv.Itoa(len(pingResults))))

	color.New(color.FgCyan).Println(header(number, len(candidates)))

	bar := newBar(number, barPadding, "")

	report := adaptiveSpeedSearch(stopCh, candidates, target, probe, func(tested, acceptable int) {
		bar.setTotal(progressTotal(tested, acceptable, target, len(candidates)))
		bar.grow(1, "")
	})

	if report.Reason.AutomaticEarlyStop() {
		bar.setTotal(report.Tested)
	}
	bar.done()

	unit := "IPs"
	if MultiPort() {
		unit = "IP:Port pairs"
	}

	fmt.Println()
	color.New(color.FgGreen).Printf("%s: %d clean %s found\n", completed, len(report.Results), unit)
	if report.Tested > 0 {
		color.New(color.FgCyan).Printf("Tested %d of %d candidates, %d with measurable speed, %d not tested\n", report.Tested, report.Candidates, report.Acceptable, report.Untested())
	}
	if report.Fallback > 0 {
		color.New(color.FgYellow).Printf("%d result(s) with both speeds at 0.00 MB/s kept as fallback\n", report.Fallback)
	}
	switch report.Reason {
	case StopTargetReached:
		color.New(color.FgCyan).Printf("Search ended: %d results with measurable speed found\n", target)
	case StopPoolExhausted:
		color.New(color.FgCyan).Printf("Search ended: all %d candidates were tested\n", report.Candidates)
	case StopSustainedFailure:
		color.New(color.FgYellow).Printf("Search stopped early: the last %d tests in a row had both speeds at 0.00 MB/s\n", report.FailureStreak)
	case StopLowSuccessRate:
		color.New(color.FgYellow).Printf("Search stopped early: success rate too low (%d of %d tests had measurable speed)\n", report.Acceptable, report.Tested)
	case StopInterrupted:
		color.New(color.FgYellow).Println("Search stopped by user (Ctrl+C), completed results were kept")
	}
	fmt.Println()

	return report
}