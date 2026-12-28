package main

import (
	"bufio"
	"errors"
	"fmt"
	"io"
	"os"
	"os/signal"
	"strings"
	"syscall"
	"time"

	"github.com/4n0nymou3/Clean-IP-Scanner/scanner"
	"github.com/4n0nymou3/Clean-IP-Scanner/utils"
	"github.com/fatih/color"
)

func readScanGoal(reader *bufio.Reader, out io.Writer) bool {
	for {
		fmt.Fprintln(out)
		color.New(color.FgCyan, color.Bold).Fprintln(out, "Select scan goal:")
		color.New(color.FgWhite).Fprintln(out, "  [1] Speed (best download/upload) (default)")
		color.New(color.FgWhite).Fprintln(out, "  [2] Game (low ping, jitter and packet loss)")
		fmt.Fprint(out, "Enter 1 or 2 (press Enter for default 1): ")
		input, err := reader.ReadString('\n')
		switch strings.TrimSpace(input) {
		case "", "1":
			return false
		case "2":
			return true
		}
		if err != nil {
			return false
		}
		color.New(color.FgRed).Fprintln(out, "Invalid choice. Please enter 1 or 2.")
	}
}

func showGameResults(report scanner.GameReport, multiPort, xray bool) {
	udpTop := report.Top(true)
	tcpTop := report.Top(false)

	if len(udpTop) > 0 {
		utils.PrintGameResults("BEST IPs FOR GAMING (UDP)", udpTop, multiPort)
	}
	if len(tcpTop) > 0 {
		if xray {
			fmt.Println()
			color.New(color.FgYellow).Println("The table below was measured over TCP, not UDP.")
			color.New(color.FgYellow).Println("Do not compare its scores with UDP scores.")
		}
		utils.PrintGameResults("TCP MEASUREMENTS", tcpTop, multiPort)
	}

	if len(udpTop)+len(tcpTop) == 0 {
		color.New(color.FgRed, color.Bold).Println("No IP passed the game quality test.")
	} else {
		color.New(color.FgWhite).Println("Score: 85+ Excellent, 70+ Good, 50+ Fair")
	}

	if xray && len(report.Results) > 0 && len(report.Group(true)) == 0 {
		fmt.Println()
		color.New(color.FgYellow, color.Bold).Println("UDP could not be measured on any IP.")
		color.New(color.FgYellow).Println("Your server may not pass UDP, or the test servers")
		color.New(color.FgYellow).Println("were unreachable. This test cannot tell which.")
	}
	fmt.Println()
}

type latencyState int

const (
	latencyDone latencyState = iota
	latencyStopped
	latencyFailed
)

func forceQuitOnNextSignal() {
	force := make(chan os.Signal, 4)
	signal.Notify(force, os.Interrupt, syscall.SIGTERM)
	go func() {
		<-force
		scanner.ShutdownXray()
		os.Exit(130)
	}()
}

func cleanupOnHangup() {
	if signal.Ignored(syscall.SIGHUP) {
		return
	}
	hangup := make(chan os.Signal, 1)
	signal.Notify(hangup, syscall.SIGHUP)
	go func() {
		<-hangup
		scanner.ShutdownXray()
		os.Exit(129)
	}()
}

var saveGameResults = utils.SaveGameResults

func gameScanEnd(report scanner.GameReport, latency latencyState) scanEnd {
	switch {
	case latency == latencyStopped || report.Interrupted:
		return scanStoppedByUser
	case latency == latencyFailed || !report.Complete():
		return scanIncomplete
	default:
		return scanCompleted
	}
}

func gameStatus(report scanner.GameReport, end scanEnd, latency latencyState) utils.GameStatus {
	status := utils.GameStatus{State: "completed"}
	switch end {
	case scanStoppedByUser:
		status.State = "interrupted"
	case scanIncomplete:
		status.State = "incomplete"
	}
	switch latency {
	case latencyStopped:
		status.Details = append(status.Details, "Latency screening was stopped before all IPs were scanned")
	case latencyFailed:
		status.Details = append(status.Details, "Latency screening failed: the Xray core did not run")
	}
	if report.Interrupted {
		status.Details = append(status.Details, "Quality test was stopped by the user")
	}
	if len(report.Failed) > 0 {
		status.Details = append(status.Details, fmt.Sprintf("%d candidates failed with a local error: %s", len(report.Failed), report.LastError))
	}
	if len(report.NotTested) > 0 {
		status.Details = append(status.Details, fmt.Sprintf("%d candidates were not tested", len(report.NotTested)))
	}
	return status
}

func finishGameScan(report scanner.GameReport, cp *scanner.Checkpoint, startTime time.Time, multiPort, xray bool, latency latencyState, sigChan chan os.Signal) {
	elapsed := time.Since(startTime)
	end := gameScanEnd(report, latency)

	showGameResults(report, multiPort, xray)

	save := func(status utils.GameStatus, rewrite bool) bool {
		err := saveGameResults(report, status, utils.GameReportFile, utils.GameListFile, multiPort)
		if err == nil {
			return true
		}
		var cleanup *utils.GameCleanupError
		if errors.As(err, &cleanup) {
			color.New(color.FgYellow).Println("Warning: new results were saved, but backup cleanup failed:")
			for _, path := range cleanup.Paths {
				color.New(color.FgYellow).Println("  " + path)
			}
			color.New(color.FgYellow).Println(cleanup.Err.Error())
			return true
		}
		color.New(color.FgRed).Printf("Error saving results: %v\n", err)
		switch {
		case rewrite:
		case errors.Is(err, utils.ErrGameRollback):
			color.New(color.FgYellow).Println("Result files may not match this scan, check them before use.")
		default:
			color.New(color.FgYellow).Println("Previous result files were not changed.")
		}
		return false
	}
	saved := save(gameStatus(report, end, latency), false)
	if !saved && end == scanCompleted {
		end = scanIncomplete
	}

	if end == scanCompleted && cp != nil {
		if err := cp.MarkCompleted(); err != nil {
			color.New(color.FgRed).Printf("Error updating checkpoint: %v\n", err)
			end = scanIncomplete
			status := gameStatus(report, end, latency)
			status.Details = append(status.Details, "The checkpoint could not be updated")
			saved = save(status, true)
			if !saved {
				if err := utils.DiscardGameResults(utils.GameReportFile, utils.GameListFile); err != nil {
					color.New(color.FgRed).Printf("Result files may be wrong, delete them: %v\n", err)
				} else {
					color.New(color.FgYellow).Println("Result files were removed to avoid a wrong status.")
				}
			}
		}
	}

	if saved {
		color.New(color.FgGreen).Println("Full report saved to " + utils.GameReportFile)
		color.New(color.FgGreen).Println("Passed IPs saved to " + utils.GameListFile)
	}
	if end != scanCompleted && cp != nil {
		color.New(color.FgYellow).Println("Scan is not finished. Choose Resume on the next run to continue.")
	}

	if saved {
		signal.Stop(sigChan)
		utils.ExportResultsToDownloads(os.Stdout, utils.DefaultExportDeps(), []string{utils.GameReportFile, utils.GameListFile})
	}

	printScanStats(elapsed, end)
}