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

func finishGameScan(report scanner.GameReport, cp *scanner.Checkpoint, pingResults []scanner.PingResult, startTime time.Time, multiPort, xray bool, sigChan chan os.Signal) {
	elapsed := time.Since(startTime)
	end := scanCompleted
	if report.Interrupted {
		end = scanStoppedByUser
	}

	if len(report.Results) == 0 {
		color.New(color.FgRed, color.Bold).Println("No game results were collected.")
		if cp != nil {
			color.New(color.FgYellow).Println("Progress was kept. Choose Resume on the next run to try again.")
		}
		printScanStats(elapsed, end)
		return
	}

	if cp != nil && !report.Interrupted {
		cp.MarkCompleted()
	}

	top := report.Results
	if len(top) > scanner.GameResultLimit {
		top = top[:scanner.GameResultLimit]
	}
	utils.PrintGameResults(top, multiPort, xray)

	if xray && !top[0].UDP {
		fmt.Println()
		color.New(color.FgYellow, color.Bold).Println("Warning: no UDP reply came through your config.")
		color.New(color.FgYellow).Println("Most online games need UDP. Values were measured over TCP.")
		color.New(color.FgYellow).Println("Try a config whose server supports UDP.")
	}
	fmt.Println()

	saved := true
	if err := utils.SaveGameResults(report.Results, "clean_ips.txt", multiPort, xray); err != nil {
		saved = false
		color.New(color.FgRed).Printf("Error saving file: %v\n", err)
	} else {
		color.New(color.FgGreen).Println("Results saved to clean_ips.txt")
	}

	list := make([]scanner.IPResult, len(top))
	for i, r := range top {
		list[i] = scanner.IPResult{IP: r.IP, Port: r.Port}
	}
	if err := utils.SaveSimpleResults(list, pingResults, "clean_ips_list.txt", multiPort); err != nil {
		saved = false
		color.New(color.FgRed).Printf("Error saving simple list: %v\n", err)
	} else {
		color.New(color.FgGreen).Println("Simple IP list saved to clean_ips_list.txt")
	}

	if saved {
		signal.Stop(sigChan)
		utils.ExportResultsToDownloads(os.Stdout, utils.DefaultExportDeps(), []string{"clean_ips.txt", "clean_ips_list.txt"})
	} else {
		fmt.Println()
		color.New(color.FgYellow).Println("Results were not copied to the Android Downloads folder because one or both result files could not be saved.")
	}

	printScanStats(elapsed, end)
}