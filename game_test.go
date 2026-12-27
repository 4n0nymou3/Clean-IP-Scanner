package main

import (
	"bufio"
	"io"
	"net"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/4n0nymou3/Clean-IP-Scanner/scanner"
	"github.com/4n0nymou3/Clean-IP-Scanner/utils"
)

func TestReadScanGoal(t *testing.T) {
	cases := map[string]bool{"\n": false, "1\n": false, "2\n": true, "x\n2\n": true, "": false}
	for input, want := range cases {
		if got := readScanGoal(bufio.NewReader(strings.NewReader(input)), io.Discard); got != want {
			t.Fatalf("input %q: got %v, want %v", input, got, want)
		}
	}
}

func listeningTarget(t *testing.T) scanner.PingResult {
	t.Helper()
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { listener.Close() })
	go func() {
		for {
			conn, err := listener.Accept()
			if err != nil {
				return
			}
			conn.Close()
		}
	}()
	return target("127.0.0.1", listener.Addr().(*net.TCPAddr).Port)
}

func target(ip string, port int) scanner.PingResult {
	return scanner.PingResult{IP: &net.IPAddr{IP: net.ParseIP(ip)}, Port: port, Sended: 4, Received: 4, Delay: time.Millisecond}
}

func closedTarget(t *testing.T) scanner.PingResult {
	t.Helper()
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	port := listener.Addr().(*net.TCPAddr).Port
	listener.Close()
	return target("127.0.0.1", port)
}

func gameCheckpoint(t *testing.T, results []scanner.PingResult) *scanner.Checkpoint {
	t.Helper()
	cp := scanner.NewCheckpoint(1, 8, []int{443}, 10, 1)
	cp.Game = true
	cp.MarkPingDone(results)
	return cp
}

func gameSandbox(t *testing.T) {
	t.Helper()
	t.Chdir(t.TempDir())
	t.Setenv("HOME", t.TempDir())
	t.Setenv("PATH", "")
}

func finish(report scanner.GameReport, cp *scanner.Checkpoint, pingStopped bool) {
	finishGameScan(report, cp, time.Now(), false, false, pingStopped, make(chan os.Signal, 1))
}

func readFile(t *testing.T, name string) string {
	t.Helper()
	data, err := os.ReadFile(name)
	if err != nil {
		t.Fatal(err)
	}
	return string(data)
}

func TestGameLifecycleWithResults(t *testing.T) {
	gameSandbox(t)
	good := listeningTarget(t)
	pings := []scanner.PingResult{good}
	cp := gameCheckpoint(t, pings)
	finish(scanner.GameTest(make(chan struct{}), pings, false), cp, false)
	if scanner.LoadCheckpoint() != nil {
		t.Fatal("completed scan is still resumable")
	}
	if !strings.Contains(readFile(t, utils.GameListFile), "127.0.0.1") {
		t.Fatal("passed IP missing from list")
	}
	if _, err := os.Stat("clean_ips_list.txt"); !os.IsNotExist(err) {
		t.Fatal("game mode must not write speed mode files")
	}
}

func TestGameLifecycleWithZeroResults(t *testing.T) {
	gameSandbox(t)
	os.WriteFile(utils.GameListFile, []byte("9.9.9.9\n"), 0644)
	pings := []scanner.PingResult{closedTarget(t)}
	cp := gameCheckpoint(t, pings)
	report := scanner.GameTest(make(chan struct{}), pings, false)
	if len(report.Results) != 0 {
		t.Fatalf("expected no results: %+v", report.Results)
	}
	finish(report, cp, false)
	if scanner.LoadCheckpoint() != nil {
		t.Fatal("zero results left an unfinished checkpoint")
	}
	if strings.Contains(readFile(t, utils.GameListFile), "9.9.9.9") {
		t.Fatal("stale list was kept")
	}
}

func TestGameLifecycleStopResumeComplete(t *testing.T) {
	gameSandbox(t)
	first := listeningTarget(t)
	second := listeningTarget(t)
	second.IP = &net.IPAddr{IP: net.ParseIP("127.0.0.1")}
	second.Delay = 2 * time.Millisecond
	pings := []scanner.PingResult{first, second}
	cp := gameCheckpoint(t, pings)

	stop := make(chan struct{})
	time.AfterFunc(8*time.Second, func() { close(stop) })
	report := scanner.GameTest(stop, pings, false)
	if !report.Interrupted || len(report.Results) != 1 || len(report.NotTested) != 1 {
		t.Fatalf("unexpected report: %+v", report)
	}
	finish(report, cp, false)
	saved := scanner.LoadCheckpoint()
	if saved == nil || !saved.Game || saved.Phase != scanner.PhaseSpeed {
		t.Fatalf("resume state lost: %+v", saved)
	}
	list := readFile(t, utils.GameListFile)
	if strings.Count(list, "127.0.0.1") != 1 {
		t.Fatalf("untested IP listed as passed:\n%s", list)
	}
	if !strings.Contains(readFile(t, utils.GameReportFile), "Selected but not tested") {
		t.Fatal("untested IP missing from report")
	}

	resumed := saved.GetPingResults()
	finish(scanner.GameTest(make(chan struct{}), resumed, false), saved, false)
	if scanner.LoadCheckpoint() != nil {
		t.Fatal("resumed scan did not complete")
	}
}

func TestGameLifecycleKeepsCheckpoint(t *testing.T) {
	cases := map[string]struct {
		report      scanner.GameReport
		pingStopped bool
	}{
		"local errors":          {scanner.GameReport{Failed: []scanner.PingResult{target("1.1.1.1", 443)}, Candidates: 1}, false},
		"stopped with nothing":  {scanner.GameReport{Interrupted: true, NotTested: []scanner.PingResult{target("1.1.1.1", 443)}, Candidates: 1}, false},
		"latency phase stopped": {scanner.GameReport{NoResponse: []scanner.PingResult{target("1.1.1.1", 443)}, Candidates: 1}, true},
	}
	for name, c := range cases {
		t.Run(name, func(t *testing.T) {
			gameSandbox(t)
			cp := gameCheckpoint(t, []scanner.PingResult{target("1.1.1.1", 443)})
			finish(c.report, cp, c.pingStopped)
			if scanner.LoadCheckpoint() == nil {
				t.Fatal("unfinished checkpoint was lost")
			}
		})
	}
}

func TestGameLifecycleSaveFailureKeepsCheckpoint(t *testing.T) {
	gameSandbox(t)
	os.Mkdir(utils.GameReportFile, 0755)
	cp := gameCheckpoint(t, []scanner.PingResult{target("1.1.1.1", 443)})
	finish(scanner.GameReport{}, cp, false)
	if scanner.LoadCheckpoint() == nil {
		t.Fatal("checkpoint completed although results were not saved")
	}
}