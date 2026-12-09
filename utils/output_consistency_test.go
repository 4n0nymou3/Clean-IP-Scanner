package utils

import (
	"bytes"
	"fmt"
	"net"
	"os"
	"regexp"
	"strconv"
	"strings"
	"testing"

	"github.com/4n0nymou3/Clean-IP-Scanner/scanner"
	"github.com/fatih/color"
)

func speedBytes(mb float64) float64 {
	return mb * 1024 * 1024
}

func sampleResults() []scanner.IPResult {
	mk := func(last, port int, dl, ul float64) scanner.IPResult {
		return scanner.IPResult{
			IP:            &net.IPAddr{IP: net.IPv4(104, 16, 1, byte(last))},
			Port:          port,
			Sended:        4,
			Received:      4,
			LossRate:      0,
			Delay:         100 + last,
			DownloadSpeed: speedBytes(dl),
			UploadSpeed:   speedBytes(ul),
		}
	}
	return []scanner.IPResult{
		mk(1, 443, 3.456, 1.2),
		mk(2, 8443, 0, 2.001),
		mk(3, 443, 1.004, 0),
		mk(4, 2053, 0.004, 0.003),
		mk(5, 443, 0, 0),
	}
}

func captureTable(t *testing.T, results []scanner.IPResult, multi bool) string {
	t.Helper()
	oldOut, oldNo := color.Output, color.NoColor
	var buf bytes.Buffer
	color.Output = &buf
	color.NoColor = true
	defer func() {
		color.Output = oldOut
		color.NoColor = oldNo
	}()
	PrintResults(results, multi)
	return buf.String()
}

func inTempDir(t *testing.T) {
	t.Helper()
	old, err := os.Getwd()
	if err != nil {
		t.Fatal(err)
	}
	if err := os.Chdir(t.TempDir()); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { os.Chdir(old) })
}

var tableRow = regexp.MustCompile(`^(\d+)\.\s+(\S+)\s.*?(-?\d+\.\d\d)MB/s\s+(-?\d+\.\d\d)MB/s\s*$`)
var tableRowMulti = regexp.MustCompile(`^(\d+)\.\s+(\S+)\s+(\d+)\s+\d+/\d+\s.*?(-?\d+\.\d\d)MB/s\s+(-?\d+\.\d\d)MB/s\s*$`)
var fileRow = regexp.MustCompile(`^(\d+)\. (\S+) \| .* \| (-?\d+\.\d\d) MB/s \| (-?\d+\.\d\d) MB/s$`)

type row struct {
	rank, endpoint, dl, ul string
}

func parseRows(t *testing.T, text string, re *regexp.Regexp) []row {
	t.Helper()
	var rows []row
	for _, line := range strings.Split(text, "\n") {
		m := re.FindStringSubmatch(strings.TrimRight(line, "\r"))
		switch {
		case m == nil:
		case len(m) == 6:
			rows = append(rows, row{m[1], net.JoinHostPort(m[2], m[3]), m[4], m[5]})
		default:
			rows = append(rows, row{m[1], m[2], m[3], m[4]})
		}
	}
	return rows
}

func TestTerminalAndFilesShowSameSelectionAndOrder(t *testing.T) {
	for _, multi := range []bool{false, true} {
		t.Run(fmt.Sprintf("multiPort=%v", multi), func(t *testing.T) {
			inTempDir(t)
			results := sampleResults()

			tableRegex := tableRow
			if multi {
				tableRegex = tableRowMulti
			}
			table := parseRows(t, captureTable(t, results, multi), tableRegex)
			if err := SaveResults(results, "clean_ips.txt", multi); err != nil {
				t.Fatal(err)
			}
			data, err := os.ReadFile("clean_ips.txt")
			if err != nil {
				t.Fatal(err)
			}
			file := parseRows(t, string(data), fileRow)

			if len(table) != len(results) || len(file) != len(results) {
				t.Fatalf("row counts differ: table=%d file=%d want=%d", len(table), len(file), len(results))
			}
			for i := range results {
				if table[i] != file[i] {
					t.Fatalf("row %d differs: terminal %+v, file %+v", i, table[i], file[i])
				}
				want := results[i].IP.String()
				if multi {
					want = net.JoinHostPort(want, strconv.Itoa(results[i].Port))
				}
				if file[i].endpoint != want {
					t.Fatalf("row %d endpoint %s, want %s", i, file[i].endpoint, want)
				}
				if file[i].dl != scanner.FormatSpeedMB(results[i].DownloadSpeed) || file[i].ul != scanner.FormatSpeedMB(results[i].UploadSpeed) {
					t.Fatalf("row %d speeds do not follow the shared formatter", i)
				}
			}

			if err := SaveSimpleResults(results, nil, "clean_ips_list.txt", multi); err != nil {
				t.Fatal(err)
			}
			list, err := os.ReadFile("clean_ips_list.txt")
			if err != nil {
				t.Fatal(err)
			}
			lines := strings.Split(strings.TrimSpace(string(list)), "\n")
			for i := range results {
				if lines[i] != file[i].endpoint {
					t.Fatalf("simple list line %d is %s, file shows %s", i, lines[i], file[i].endpoint)
				}
			}
		})
	}
}

func TestDisplayedSpeedFormatIsUnchanged(t *testing.T) {
	inTempDir(t)
	results := []scanner.IPResult{{
		IP:            &net.IPAddr{IP: net.IPv4(1, 2, 3, 4)},
		Port:          443,
		Sended:        4,
		Received:      3,
		LossRate:      0.25,
		Delay:         120,
		DownloadSpeed: speedBytes(2.5),
		UploadSpeed:   speedBytes(0.004),
	}}
	if err := SaveResults(results, "clean_ips.txt", false); err != nil {
		t.Fatal(err)
	}
	data, _ := os.ReadFile("clean_ips.txt")
	want := "1. 1.2.3.4 | Sent: 4 | Recv: 3 | Loss: 0.25 | 120ms | 2.50 MB/s | 0.00 MB/s\n"
	if !strings.Contains(string(data), want) {
		t.Fatalf("saved line format changed:\n%s", data)
	}
	table := captureTable(t, results, false)
	if !strings.Contains(table, "2.50MB/s") || !strings.Contains(table, "0.00MB/s") {
		t.Fatalf("terminal speed format changed:\n%s", table)
	}
}

func TestZeroClassificationMatchesWhatBothOutputsShow(t *testing.T) {
	inTempDir(t)
	for _, r := range sampleResults() {
		shownDL := fmt.Sprintf("%.2f", r.DownloadSpeed/1024/1024)
		shownUL := fmt.Sprintf("%.2f", r.UploadSpeed/1024/1024)
		want := shownDL == "0.00" && shownUL == "0.00"
		if r.BothSpeedsZero() != want {
			t.Fatalf("classification %v disagrees with displayed %s / %s", r.BothSpeedsZero(), shownDL, shownUL)
		}
	}
}