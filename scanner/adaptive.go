package scanner

import (
	"fmt"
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

type speedSearchOutcome struct {
	results    []IPResult
	tested     int
	acceptable int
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

func adaptiveSpeedSearch(stopCh <-chan struct{}, candidates []PingResult, target int, probe speedProbe, progress func(tested, acceptable int)) speedSearchOutcome {
	var acceptable, fallback []rankedSpeedResult
	tested := 0

	for i, pr := range candidates {
		if len(acceptable) >= target || stopRequested(stopCh) {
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
			DownloadSpeed: download,
			UploadSpeed:   upload,
		}
		if res.BothSpeedsZero() {
			if len(fallback) < target {
				fallback = append(fallback, rankedSpeedResult{result: res, order: i})
			}
		} else {
			acceptable = append(acceptable, rankedSpeedResult{result: res, order: i})
		}
		if progress != nil {
			progress(tested, len(acceptable))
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

	return speedSearchOutcome{results: results, tested: tested, acceptable: len(acceptable)}
}

func runSpeedPhase(stopCh <-chan struct{}, pingResults []PingResult, target int, header speedHeader, completed string, probe speedProbe) []IPResult {
	candidates := orderedSpeedCandidates(pingResults)
	number := target
	if len(candidates) < number {
		number = len(candidates)
	}

	barPadding := "     " + strings.Repeat(" ", len(strconv.Itoa(len(pingResults))))

	color.New(color.FgCyan).Println(header(number, len(candidates)))

	bar := newBar(number, barPadding, "")

	outcome := adaptiveSpeedSearch(stopCh, candidates, target, probe, func(tested, acceptable int) {
		missing := target - acceptable
		if remaining := len(candidates) - tested; missing > remaining {
			missing = remaining
		}
		bar.setTotal(tested + missing)
		bar.grow(1, "")
	})

	bar.done()

	results := outcome.results
	fallbackShown := 0
	for _, r := range results {
		if r.BothSpeedsZero() {
			fallbackShown++
		}
	}

	unit := "IPs"
	if MultiPort() {
		unit = "IP:Port pairs"
	}

	fmt.Println()
	color.New(color.FgGreen).Printf("%s: %d clean %s found\n", completed, len(results), unit)
	if outcome.tested > 0 {
		color.New(color.FgCyan).Printf("Tested %d of %d candidates, %d with measurable speed\n", outcome.tested, len(candidates), outcome.acceptable)
	}
	if fallbackShown > 0 {
		color.New(color.FgYellow).Printf("%d result(s) with both speeds at 0.00 MB/s kept as fallback\n", fallbackShown)
	}
	fmt.Println()

	return results
}