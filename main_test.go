package main

import (
	"bytes"
	"strings"
	"testing"
	"time"

	"github.com/4n0nymou3/Clean-IP-Scanner/scanner"
	"github.com/fatih/color"
)

func TestScanEndFollowsTheSpeedSearchReason(t *testing.T) {
	cases := map[scanner.StopReason]scanEnd{
		scanner.StopTargetReached:    scanCompleted,
		scanner.StopPoolExhausted:    scanCompleted,
		scanner.StopSustainedFailure: scanEndedEarly,
		scanner.StopLowSuccessRate:   scanEndedEarly,
		scanner.StopInterrupted:      scanStoppedByUser,
	}
	for reason, want := range cases {
		if got := scanEndFor(reason); got != want {
			t.Errorf("reason %d mapped to %d, want %d", reason, got, want)
		}
	}
}

func TestScanStatsTitleMatchesEnd(t *testing.T) {
	oldOut, oldNo := color.Output, color.NoColor
	defer func() {
		color.Output = oldOut
		color.NoColor = oldNo
	}()
	color.NoColor = true
	titles := map[scanEnd]string{
		scanCompleted:     "Scan completed successfully!",
		scanStoppedByUser: "Scan stopped by user",
		scanEndedEarly:    "Scan ended early",
	}
	for end, want := range titles {
		var buf bytes.Buffer
		color.Output = &buf
		printScanStats(time.Second, end)
		out := buf.String()
		if !strings.Contains(out, want) {
			t.Errorf("end %d: missing title %q in %q", end, want, out)
		}
		for other, title := range titles {
			if other != end && strings.Contains(out, title) {
				t.Errorf("end %d also printed the title for %d", end, other)
			}
		}
	}
}