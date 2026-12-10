package main

import (
	"bufio"
	"errors"
	"fmt"
	"io"
	"os"
	"os/signal"
	"strconv"
	"strings"
	"sync/atomic"
	"syscall"
	"time"

	"github.com/4n0nymou3/Clean-IP-Scanner/config"
	"github.com/4n0nymou3/Clean-IP-Scanner/scanner"
	"github.com/4n0nymou3/Clean-IP-Scanner/utils"
	"github.com/fatih/color"
)

const version = "5.0.0"

func clearScreen() {
	fmt.Print("\033[H\033[2J\033[3J")
}

func formatDuration(d time.Duration) string {
	h := int(d.Hours())
	m := int(d.Minutes()) % 60
	s := int(d.Seconds()) % 60
	return fmt.Sprintf("%02d:%02d:%02d", h, m, s)
}

const statsBoxWidth = 49

type scanEnd int

const (
	scanCompleted scanEnd = iota
	scanStoppedByUser
	scanEndedEarly
)

const (
	phasePing int32 = iota
	phaseSpeed
	phaseFinished
)

func scanEndFor(reason scanner.StopReason) scanEnd {
	switch {
	case reason.Interrupted():
		return scanStoppedByUser
	case reason.AutomaticEarlyStop():
		return scanEndedEarly
	default:
		return scanCompleted
	}
}

func printScanStats(elapsed time.Duration, end scanEnd) {
	fmt.Println()
	cyan := color.New(color.FgCyan, color.Bold)
	cyan.Println(strings.Repeat("=", statsBoxWidth))
	switch end {
	case scanStoppedByUser:
		color.New(color.FgYellow, color.Bold).Println(utils.CenterText(statsBoxWidth, "Scan stopped by user"))
	case scanEndedEarly:
		color.New(color.FgYellow, color.Bold).Println(utils.CenterText(statsBoxWidth, "Scan ended early"))
	default:
		cyan.Println(utils.CenterText(statsBoxWidth, "Scan completed successfully!"))
	}
	cyan.Println(strings.Repeat("=", statsBoxWidth))
	fmt.Println()
	color.New(color.FgCyan).Printf("  Scan Duration : %s\n", formatDuration(elapsed))
	fmt.Println()
}

func exitWithConfigError(err error) {
	fmt.Println()
	if errors.Is(err, io.EOF) || errors.Is(err, io.ErrUnexpectedEOF) {
		color.New(color.FgRed).Println("Error: input was closed before a valid Xray configuration was provided.")
	} else {
		color.New(color.FgRed).Println("Error: " + err.Error())
	}
	os.Exit(1)
}

func runXrayPreflight(ports []int) {
	fmt.Println()
	color.New(color.FgCyan).Println("Checking your Xray configuration with the Xray core...")
	notes, err := scanner.PreflightXrayConfig(ports)
	if err != nil {
		fmt.Println()
		color.New(color.FgRed, color.Bold).Println("XRAY CONFIGURATION ERROR!")
		color.New(color.FgYellow).Println("The scan was not started because your configuration cannot be used.")
		fmt.Println()
		color.New(color.FgWhite).Println(err.Error())
		fmt.Println()
		color.New(color.FgWhite).Println("Fix the configuration (choose Xray scan again and edit it), then run the scanner again.")
		os.Exit(1)
	}
	for _, note := range notes {
		color.New(color.FgYellow).Println("Note: " + note)
	}
	color.New(color.FgGreen).Println("Xray configuration check passed!")
}

func askScanMode() int {
	reader := bufio.NewReader(os.Stdin)
	for {
		fmt.Println()
		color.New(color.FgCyan, color.Bold).Println("Select scan mode:")
		color.New(color.FgWhite).Println("  [1] Normal scan (TCP ping + speed test)")
		color.New(color.FgWhite).Println("  [2] Xray scan (uses Xray core with your config)")
		fmt.Print("Enter 1 or 2: ")
		input, _ := reader.ReadString('\n')
		input = strings.TrimSpace(input)
		if input == "1" {
			return 1
		} else if input == "2" {
			if _, err := os.Stat("./xray/xray"); os.IsNotExist(err) {
				fmt.Println()
				color.New(color.FgRed).Println("Error: Xray binary not found. Please reinstall the tool.")
				os.Exit(1)
			}
			if err := scanner.EnsureXrayConfig(reader, os.Stdout); err != nil {
				exitWithConfigError(err)
			}
			fmt.Println()
			color.New(color.FgCyan).Println("Running Xray environment self-test...")
			if err := scanner.SelfTestXray(); err != nil {
				fmt.Println()
				color.New(color.FgRed, color.Bold).Println("XRAY SELF-TEST FAILED!")
				color.New(color.FgYellow).Println("The Xray core could not start correctly on your device.")
				fmt.Println()
				color.New(color.FgWhite).Println(err.Error())
				os.Exit(1)
			}
			color.New(color.FgGreen).Println("Xray self-test passed successfully!")
			return 2
		}
		color.New(color.FgRed).Println("Invalid choice. Please enter 1 or 2.")
	}
}

func askWorkerCount() int {
	reader := bufio.NewReader(os.Stdin)
	for {
		fmt.Println()
		color.New(color.FgCyan, color.Bold).Println("Select number of parallel workers for Xray scan:")
		color.New(color.FgWhite).Println("  4  - Recommended for weak/older devices")
		color.New(color.FgWhite).Println("  8  - Recommended for most devices (default)")
		color.New(color.FgWhite).Println("  16 - Recommended for powerful devices")
		color.New(color.FgWhite).Println("  Valid range: 1 to 16")
		fmt.Print("Enter worker count (press Enter for default 8): ")
		input, _ := reader.ReadString('\n')
		input = strings.TrimSpace(input)
		if input == "" {
			return 8
		}
		n, err := strconv.Atoi(input)
		if err != nil || n < 1 || n > 16 {
			color.New(color.FgRed).Println("Invalid input. Please enter a number between 1 and 16.")
			continue
		}
		return n
	}
}

func askScanPorts() []int {
	reader := bufio.NewReader(os.Stdin)
	for {
		fmt.Println()
		color.New(color.FgCyan, color.Bold).Println("Enter scan port(s):")
		color.New(color.FgWhite).Println("  Press Enter to use the default port (443)")
		color.New(color.FgWhite).Printf("  Or enter 1 to %d ports (1-65535), separated by commas\n", scanner.MaxPorts)
		color.New(color.FgWhite).Println("  Example: 443,8443,2053")
		fmt.Print("Port(s): ")
		input, _ := reader.ReadString('\n')
		input = strings.TrimSpace(input)
		if input == "" {
			return nil
		}
		ports, duplicates, err := scanner.ParsePorts(input)
		if err != nil {
			color.New(color.FgRed).Println("Invalid input: " + err.Error())
			continue
		}
		if duplicates {
			color.New(color.FgYellow).Println("Duplicate ports were removed.")
		}
		return ports
	}
}

func askResumeOrNew() bool {
	reader := bufio.NewReader(os.Stdin)
	for {
		fmt.Print("Enter R to resume previous scan or N to start a new scan: ")
		input, _ := reader.ReadString('\n')
		input = strings.TrimSpace(strings.ToUpper(input))
		if input == "R" {
			return true
		} else if input == "N" {
			return false
		}
		color.New(color.FgRed).Println("Invalid input. Please enter R or N.")
	}
}

func main() {
	clearScreen()

	utils.PrintHeader()
	utils.PrintDesigner()

	cyan := color.New(color.FgCyan)
	cyan.Printf("Version: %s\n", version)
	fmt.Println()

	color.New(color.FgYellow).Println("Optimized for Iran network conditions")
	color.New(color.FgYellow).Println("Press Ctrl+C at any time to stop and see results found so far.")
	fmt.Println()

	var (
		mode          int
		workers       int
		scanPorts     []int
		cp            *scanner.Checkpoint
		resuming      bool
		existingPRs   []scanner.PingResult
		skipPingPhase bool
	)

	const unfinishedBoxInner = 49
	unfinishedBorder := "+" + strings.Repeat("-", unfinishedBoxInner) + "+"

	existingCP := scanner.LoadCheckpoint()
	if existingCP != nil {
		fmt.Println()
		color.New(color.FgYellow, color.Bold).Println(unfinishedBorder)
		color.New(color.FgYellow, color.Bold).Println("|" + utils.CenterInBox(unfinishedBoxInner, "UNFINISHED SCAN DETECTED") + "|")
		color.New(color.FgYellow, color.Bold).Println(unfinishedBorder)
		fmt.Println()

		modeStr := "Normal (TCP)"
		if existingCP.Mode == 2 {
			modeStr = fmt.Sprintf("Xray (%d workers)", existingCP.Workers)
		}
		scanned := existingCP.ProgressIndex
		total := existingCP.TotalIPs
		found := len(existingCP.PingResults)
		cpPorts := existingCP.GetPorts()
		cpMulti := len(cpPorts) > 1
		pct := 0
		if total > 0 {
			pct = scanned * 100 / total
		}

		color.New(color.FgCyan).Printf("  Previous scan mode : %s\n", modeStr)
		color.New(color.FgCyan).Printf("  Progress           : %d / %d IPs (%d%%)\n", scanned, total, pct)
		if cpMulti {
			color.New(color.FgCyan).Printf("  Ports              : %d ports\n", len(cpPorts))
			color.New(color.FgCyan).Printf("  Responsive IP:Port : %d found so far (%d unique IPs)\n", found, existingCP.UniqueIPCount())
		} else {
			color.New(color.FgCyan).Printf("  Responsive IPs     : %d found so far\n", found)
		}
		color.New(color.FgCyan).Printf("  Saved at           : %s\n", existingCP.SavedAt)
		fmt.Println()

		resuming = askResumeOrNew()

		if resuming {
			cp = existingCP
			mode = cp.Mode
			workers = cp.Workers
			scanPorts = cp.GetPorts()
			existingPRs = cp.GetPingResults()
			skipPingPhase = cp.Phase == scanner.PhaseSpeed
			fmt.Println()
			color.New(color.FgGreen).Println("Resuming previous scan...")
			if mode == 2 {
				if err := scanner.EnsureXrayConfig(bufio.NewReader(os.Stdin), os.Stdout); err != nil {
					exitWithConfigError(err)
				}
			}
		} else {
			scanner.DeleteCheckpoint()
			fmt.Println()
		}
	}

	if !resuming {
		mode = askScanMode()
		workers = 8
		if mode == 2 {
			workers = askWorkerCount()
		}
		scanPorts = askScanPorts()
	}

	scanner.SetPorts(scanPorts)
	if mode == 2 {
		runXrayPreflight(scanPorts)
	}
	multiPort := scanner.MultiPort()

	unit := "IPs"
	unitParen := "IP(s)"
	if multiPort {
		unit = "IP:Port pairs"
		unitParen = "IP:Port pair(s)"
		fmt.Println()
		utils.PrintScanPorts(scanPorts)
	}

	time.Sleep(500 * time.Millisecond)

	stopPingCh := make(chan struct{})
	stopSpeedCh := make(chan struct{})
	scanPhase := phasePing

	sigChan := make(chan os.Signal, 1)
	signal.Notify(sigChan, os.Interrupt, syscall.SIGTERM)

	go func() {
		for {
			<-sigChan
			fmt.Println()
			switch atomic.LoadInt32(&scanPhase) {
			case phasePing:
				color.New(color.FgYellow, color.Bold).Println("Interrupt received. Stopping ping phase and proceeding to speed test with IPs found so far...")
				select {
				case <-stopPingCh:
				default:
					close(stopPingCh)
				}
			case phaseSpeed:
				color.New(color.FgYellow, color.Bold).Println("Interrupt received. Stopping speed test and collecting results...")
				signal.Reset(os.Interrupt)
				select {
				case <-stopSpeedCh:
				default:
					close(stopSpeedCh)
				}
				return
			default:
				color.New(color.FgYellow, color.Bold).Println("The search has already finished. Saving results...")
			}
		}
	}()

	startTime := time.Now()

	pingResults := make([]scanner.PingResult, 0)
	pingWasStopped := false

	if skipPingPhase {
		color.New(color.FgCyan).Printf("Resuming at speed test phase with %d responsive %s...\n\n", len(existingPRs), unit)
		atomic.StoreInt32(&scanPhase, phaseSpeed)
		pingResults = existingPRs
	} else {
		ipRanges := config.GetCloudflareRanges()
		var scanIPs []scanner.CompactIP

		if resuming && cp != nil {
			color.New(color.FgCyan).Println("Rebuilding IP list from saved seed...")
			allIPs := scanner.GenerateIPsWithSeed(ipRanges, cp.Seed)
			start := cp.ProgressIndex
			if start >= len(allIPs) {
				start = len(allIPs)
			}
			scanIPs = allIPs[start:]
			color.New(color.FgCyan).Printf("Resuming ping phase: %d of %d IPs remaining\n\n", len(scanIPs), cp.TotalIPs)
		} else {
			allIPs, seed := scanner.GenerateIPs(ipRanges)
			scanIPs = allIPs
			cp = scanner.NewCheckpoint(mode, workers, scanPorts, len(allIPs), seed)
			cp.Save()
			fmt.Println()
		}

		if len(scanIPs) == 0 {
			color.New(color.FgRed, color.Bold).Println("No IPs to scan!")
			fmt.Println()
			color.New(color.FgYellow).Println("Check config/ip_ranges.txt — all entries may have been skipped.")
			color.New(color.FgYellow).Println("For IPv6, use subnets of /108 or smaller (e.g., 2606:4700::/108).")
			os.Exit(1)
		}

		var newPingResults []scanner.PingResult
		if mode == 1 {
			newPingResults = scanner.PingIPs(stopPingCh, scanIPs, cp, existingPRs)
		} else {
			newPingResults = scanner.PingIPsViaXray(stopPingCh, scanIPs, workers, cp, existingPRs)
		}

		atomic.StoreInt32(&scanPhase, phaseSpeed)
		pingResults = append(existingPRs, newPingResults...)

		select {
		case <-stopPingCh:
			pingWasStopped = true
		default:
		}

		if pingWasStopped && len(pingResults) == 0 {
			elapsed := time.Since(startTime)
			color.New(color.FgYellow).Println("Scan stopped during latency test. No responsive IPs found yet.")
			if cp != nil {
				cp.SetPingResults(pingResults)
				cp.Save()
			}
			printScanStats(elapsed, scanStoppedByUser)
			return
		}

		if !pingWasStopped && len(pingResults) == 0 {
			color.New(color.FgRed, color.Bold).Println("No responsive IPs found!")
			fmt.Println()
			color.New(color.FgYellow).Println("Try running again. Network conditions may vary.")
			elapsed := time.Since(startTime)
			scanner.DeleteCheckpoint()
			printScanStats(elapsed, scanCompleted)
			return
		}

		if cp != nil {
			if pingWasStopped {
				cp.SetPingResults(pingResults)
				cp.Save()
			} else {
				cp.MarkPingDone(pingResults)
			}
		}
	}

	fmt.Println()
	atomic.StoreInt32(&scanPhase, phaseSpeed)

	var report scanner.SpeedReport
	if mode == 1 {
		report = scanner.SpeedTest(stopSpeedCh, pingResults)
	} else {
		report = scanner.SpeedTestViaXray(stopSpeedCh, pingResults)
	}
	atomic.StoreInt32(&scanPhase, phaseFinished)

	elapsed := time.Since(startTime)

	results := report.Results
	interrupted := report.Reason.Interrupted()
	end := scanEndFor(report.Reason)

	cp.RecordSpeedOutcome(report.Reason)

	if len(results) == 0 {
		red := color.New(color.FgRed, color.Bold)
		if interrupted {
			red.Println("No clean IPs found before scan was stopped.")
		} else {
			red.Println("No clean IPs found.")
			fmt.Println()
			color.New(color.FgYellow).Println("Try running again at a different time.")
		}
		printScanStats(elapsed, end)
		return
	}

	topResults := results
	if len(results) > 10 {
		topResults = results[:10]
	}

	if interrupted {
		color.New(color.FgYellow, color.Bold).Printf(
			"\nShowing %d clean %s found before scan was stopped:\n", len(results), unitParen)
	}

	utils.PrintResults(topResults, multiPort)

	resultsSaved := false
	if err := utils.SaveResults(results, "clean_ips.txt", multiPort); err != nil {
		color.New(color.FgRed).Printf("Error saving file: %v\n", err)
	} else {
		resultsSaved = true
		color.New(color.FgGreen).Println("Results saved to clean_ips.txt")
		color.New(color.FgGreen).Printf("Total clean %s found: %d\n", unit, len(results))
	}

	listSaved := false
	if err := utils.SaveSimpleResults(topResults, pingResults, "clean_ips_list.txt", multiPort); err != nil {
		color.New(color.FgRed).Printf("Error saving simple list: %v\n", err)
	} else {
		listSaved = true
		color.New(color.FgGreen).Println("Simple IP list saved to clean_ips_list.txt")
	}

	if resultsSaved && listSaved {
		signal.Stop(sigChan)
		utils.ExportResultsToDownloads(os.Stdout, utils.DefaultExportDeps(), []string{"clean_ips.txt", "clean_ips_list.txt"})
	} else {
		fmt.Println()
		color.New(color.FgYellow).Println("Results were not copied to the Android Downloads folder because one or both result files could not be saved.")
	}

	if cp != nil && report.Reason.AutomaticEarlyStop() {
		color.New(color.FgYellow).Println("Progress was kept. Choose Resume on the next run to try the same responsive IPs again.")
	}

	printScanStats(elapsed, end)
}