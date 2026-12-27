package main

import (
	"bufio"
	"fmt"
	"io"
	"os"
	"os/signal"
	"strings"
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

func finishGameScan(report scanner.GameReport, cp *scanner.Checkpoint, startTime time.Time, multiPort, xray, pingStopped bool, sigChan chan os.Signal) {
	elapsed := time.Since(startTime)
	end := scanCompleted
	if report.Interrupted {
		end = scanStoppedByUser
	}

	complete := report.Complete() && !pingStopped
	saved := false

	if !report.Complete() && report.Evaluated() == 0 {
		color.New(color.FgRed, color.Bold).Println("No candidate was evaluated, result files were not changed.")
	} else {
		showGameResults(report, multiPort, xray)
		if err := utils.SaveGameResults(report, utils.GameReportFile, utils.GameListFile, multiPort); err != nil {
			color.New(color.FgRed).Printf("Error saving results: %v\n", err)
			complete = false
		} else {
			saved = true
			color.New(color.FgGreen).Println("Full report saved to " + utils.GameReportFile)
			color.New(color.FgGreen).Println("Passed IPs saved to " + utils.GameListFile)
		}
	}

	if cp != nil {
		if complete {
			cp.MarkCompleted()
		} else {
			color.New(color.FgYellow).Println("Scan is not finished. Choose Resume on the next run to continue.")
		}
	}

	if saved {
		signal.Stop(sigChan)
		utils.ExportResultsToDownloads(os.Stdout, utils.DefaultExportDeps(), []string{utils.GameReportFile, utils.GameListFile})
	}

	printScanStats(elapsed, end)
}