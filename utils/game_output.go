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

func gameUDPLabel(udp, xray bool) string {
	switch {
	case !xray:
		return "-"
	case udp:
		return "Yes"
	default:
		return "No"
	}
}

func lossPercent(rate float64) string {
	return fmt.Sprintf("%.0f%%", rate*100)
}

func PrintGameResults(results []scanner.GameResult, showPort, xray bool) {
	width := tableWidth
	ipWidth := 20
	if showPort {
		ipWidth = 16
		for _, r := range results {
			if l := len(r.IP.String()) + 1; l > ipWidth {
				ipWidth = l
			}
		}
		width = 47 + ipWidth
	}

	cyan := color.New(color.FgCyan, color.Bold)
	cyan.Println(strings.Repeat("=", width))
	cyan.Println(CenterText(width, "BEST IPs FOR GAMING"))
	cyan.Println(strings.Repeat("=", width))
	fmt.Println()

	row := func(c *color.Color, rank, ip, port, ping, jitter, p95, loss, score, udp string) {
		if showPort {
			layout := fmt.Sprintf("%%-4s%%-%ds%%-6s%%-7s%%-6s%%-7s%%-6s%%-7s%%-4s\n", ipWidth)
			c.Printf(layout, rank, ip, port, ping, jitter, p95, loss, score, udp)
			return
		}
		c.Printf("%-4s%-20s%-8s%-8s%-8s%-7s%-7s%-4s\n", rank, ip, ping, jitter, p95, loss, score, udp)
	}

	row(color.New(color.FgGreen, color.Bold), "#", "IP", "Port", "Ping", "Jit", "P95", "Loss", "Score", "UDP")
	cyan.Println(strings.Repeat("-", width))
	for i, r := range results {
		row(rankColor(i, len(results)),
			fmt.Sprintf("%d.", i+1),
			r.IP.String(),
			strconv.Itoa(r.Port),
			fmt.Sprintf("%dms", r.Ping),
			fmt.Sprintf("%dms", r.Jitter),
			fmt.Sprintf("%dms", r.P95),
			lossPercent(r.LossRate),
			strconv.Itoa(r.Score),
			gameUDPLabel(r.UDP, xray))
	}
	cyan.Println(strings.Repeat("=", width))
	color.New(color.FgWhite).Println("Score: 85+ Excellent, 70+ Good, 50+ Fair")
	if xray {
		for _, r := range results {
			if !r.UDP {
				color.New(color.FgWhite).Println("UDP No: TCP values only, score limited to 49")
				break
			}
		}
	}
}

func SaveGameResults(results []scanner.GameResult, filename string, showPort, xray bool) error {
	file, err := os.Create(filename)
	if err != nil {
		return err
	}
	defer file.Close()

	var b strings.Builder
	b.WriteString("# Clean IPs (Game mode)\n")
	fmt.Fprintf(&b, "# Generated at: %s\n", time.Now().Format("2006-01-02 15:04:05"))
	fmt.Fprintf(&b, "# Total results: %d\n", len(results))
	b.WriteString("#\n")
	b.WriteString("# Format: Rank | IP | Sent | Received | Loss | Ping | Jitter | P95 | Score | UDP\n")
	b.WriteString("#===========================================================================\n\n")
	for i, r := range results {
		fmt.Fprintf(&b, "%d. %s | Sent: %d | Recv: %d | Loss: %s | Ping: %dms | Jitter: %dms | P95: %dms | Score: %d (%s) | UDP: %s\n",
			i+1, endpoint(r.IP, r.Port, showPort), r.Sent, r.Received, lossPercent(r.LossRate),
			r.Ping, r.Jitter, r.P95, r.Score, scanner.GameGrade(r.Score), gameUDPLabel(r.UDP, xray))
	}
	b.WriteString("\n# End of results\n")
	_, err = file.WriteString(b.String())
	return err
}