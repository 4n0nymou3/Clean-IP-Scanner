package utils

import (
	"fmt"
	"os"
	"strconv"
	"strings"
	"time"

	"github.com/4n0nymou3/Clean-IP-Scanner/scanner"
	"github.com/fatih/color"
)

const (
	GameReportFile = "game_ips.txt"
	GameListFile   = "game_ips_list.txt"
)

func gameUDPLabel(status scanner.UDPStatus) string {
	switch status {
	case scanner.UDPWorking:
		return "Yes"
	case scanner.UDPDegraded:
		return "Weak"
	case scanner.UDPUnsupported:
		return "No"
	case scanner.UDPUnknown:
		return "Unknown"
	default:
		return "-"
	}
}

type GameStatus struct {
	State   string
	Details []string
}

func missPercent(rate float64) string {
	return fmt.Sprintf("%.0f%%", rate*100)
}

func PrintGameResults(title string, results []scanner.GameResult, showPort bool) {
	ipWidth := 18
	if showPort {
		ipWidth = 16
	}
	for _, r := range results {
		if l := len(r.IP.String()) + 1; l > ipWidth {
			ipWidth = l
		}
	}
	width := 43 + ipWidth
	if showPort {
		width += 6
	}

	cyan := color.New(color.FgCyan, color.Bold)
	cyan.Println(strings.Repeat("=", width))
	cyan.Println(CenterText(width, title))
	cyan.Println(strings.Repeat("=", width))

	row := func(c *color.Color, rank, ip, port, average, jitter, p95, loss, score, udp string) {
		address := fmt.Sprintf("%-*s", ipWidth, ip)
		if showPort {
			address += fmt.Sprintf("%-6s", port)
		}
		c.Printf("%-4s%s%-7s%-6s%-7s%-6s%-6s%-7s\n", rank, address, average, jitter, p95, loss, score, udp)
	}

	missColumn := "Loss"
	if len(results) > 0 && results[0].Method != scanner.GameMethodUDP {
		missColumn = "Fail"
	}
	row(color.New(color.FgGreen, color.Bold), "#", "IP", "Port", "Avg", "Jit", "P95", missColumn, "Score", "UDP")
	cyan.Println(strings.Repeat("-", width))
	for i, r := range results {
		row(rankColor(i, len(results)),
			fmt.Sprintf("%d.", i+1),
			r.IP.String(),
			strconv.Itoa(r.Port),
			fmt.Sprintf("%dms", r.Average),
			fmt.Sprintf("%dms", r.Jitter),
			fmt.Sprintf("%dms", r.P95),
			missPercent(r.MissRate),
			strconv.Itoa(r.Score),
			gameUDPLabel(r.UDP))
	}
	cyan.Println(strings.Repeat("=", width))
}

func gameResultLine(r scanner.GameResult, showPort bool) string {
	line := fmt.Sprintf("%s | Method: %s | UDP: %s | Sent: %d | Recv: %d | %s: %s | Avg: %dms | Jitter: %dms | P95: %dms | Score: %d (%s)",
		endpoint(r.IP, r.Port, showPort), r.Method, gameUDPLabel(r.UDP), r.Sent, r.Received, r.MissLabel(), missPercent(r.MissRate),
		r.Average, r.Jitter, r.P95, r.Score, scanner.GameGrade(r.Score))
	if r.Note != "" {
		line += " | Note: " + r.Note
	}
	return line
}

func gameEndpoints(results []scanner.PingResult, showPort bool) []string {
	lines := make([]string, len(results))
	for i, r := range results {
		lines[i] = endpoint(r.IP, r.Port, showPort)
	}
	return lines
}

func writeSection(b *strings.Builder, title string, lines []string) {
	if len(lines) == 0 {
		return
	}
	fmt.Fprintf(b, "\n## %s (%d)\n", title, len(lines))
	for _, line := range lines {
		b.WriteString(line + "\n")
	}
}

func SaveGameResults(report scanner.GameReport, status GameStatus, reportFile, listFile string, showPort bool) error {
	var full, list strings.Builder
	now := time.Now().Format("2006-01-02 15:04:05")

	full.WriteString("# Clean IP Scanner - Game mode report\n")
	fmt.Fprintf(&full, "# Generated at: %s\n", now)
	fmt.Fprintf(&full, "# Status: %s\n", status.State)
	for _, detail := range status.Details {
		fmt.Fprintf(&full, "# %s\n", detail)
	}

	list.WriteString("# Game mode IPs that passed the quality test (score 50 or higher)\n")
	fmt.Fprintf(&list, "# Scan status: %s\n", status.State)

	for _, group := range []struct {
		udp   bool
		title string
		head  string
	}{
		{true, "Measured over UDP", "# Tested over UDP"},
		{false, "Measured over TCP (UDP quality not measured)", "# Tested over TCP only (UDP not measured)"},
	} {
		top := report.Top(group.udp)
		var measured []string
		for _, r := range report.Group(group.udp) {
			measured = append(measured, gameResultLine(r, showPort))
		}
		writeSection(&full, group.title, measured)
		if len(top) > 0 {
			list.WriteString(group.head + "\n")
			for _, r := range top {
				list.WriteString(endpoint(r.IP, r.Port, showPort) + "\n")
			}
		}
	}

	writeSection(&full, "Quality test ran, no response", gameEndpoints(report.NoResponse, showPort))
	writeSection(&full, "Selected but test failed (local error)", gameEndpoints(report.Failed, showPort))
	writeSection(&full, "Selected but not tested", gameEndpoints(report.NotTested, showPort))
	writeSection(&full, "Passed latency screening only, never quality tested", gameEndpoints(report.Screened, showPort))

	if err := os.WriteFile(reportFile, []byte(full.String()), 0644); err != nil {
		return err
	}
	return os.WriteFile(listFile, []byte(list.String()), 0644)
}