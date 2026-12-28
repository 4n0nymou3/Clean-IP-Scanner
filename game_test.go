package main

import (
	"bufio"
	"errors"
	"io"
	"net"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/4n0nymou3/Clean-IP-Scanner/scanner"
	"github.com/4n0nymou3/Clean-IP-Scanner/utils"
	"github.com/fatih/color"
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

func finish(report scanner.GameReport, cp *scanner.Checkpoint, latency latencyState) {
	finishGameScan(report, cp, time.Now(), false, false, latency, make(chan os.Signal, 1))
}

func readFile(t *testing.T, name string) string {
	t.Helper()
	data, err := os.ReadFile(name)
	if err != nil {
		t.Fatal(err)
	}
	return string(data)
}

func capture(t *testing.T, action func()) string {
	t.Helper()
	reader, writer, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	stdout, colorOut, noColor := os.Stdout, color.Output, color.NoColor
	os.Stdout, color.Output, color.NoColor = writer, writer, true
	collected := make(chan string)
	go func() {
		data, _ := io.ReadAll(reader)
		collected <- string(data)
	}()
	defer func() { os.Stdout, color.Output, color.NoColor = stdout, colorOut, noColor }()
	action()
	writer.Close()
	return <-collected
}

func assertOutcome(t *testing.T, state, output string) {
	t.Helper()
	messages := map[string]string{
		"completed":   "Scan completed successfully!",
		"interrupted": "Scan stopped by user",
		"incomplete":  "Scan not finished",
	}
	for name, message := range messages {
		if strings.Contains(output, message) != (name == state) {
			t.Fatalf("state %s, terminal output:\n%s", state, output)
		}
	}
	for _, file := range []string{utils.GameReportFile, utils.GameListFile} {
		if content := readFile(t, file); !strings.Contains(content, "tatus: "+state+"\n") {
			t.Fatalf("%s does not say %s:\n%s", file, state, content)
		}
	}
	checkpoint := scanner.LoadCheckpoint()
	if (checkpoint == nil) != (state == "completed") {
		t.Fatalf("state %s, resumable checkpoint: %v", state, checkpoint != nil)
	}
	if strings.Contains(output, "Choose Resume") != (state != "completed") {
		t.Fatalf("state %s, resume hint is wrong:\n%s", state, output)
	}
}

func runGame(t *testing.T, stop chan struct{}, pings []scanner.PingResult, cp *scanner.Checkpoint, latency latencyState, xray bool) (scanner.GameReport, string) {
	t.Helper()
	var report scanner.GameReport
	output := capture(t, func() {
		report = scanner.GameTest(stop, pings, xray)
		finishGameScan(report, cp, time.Now(), false, xray, latency, make(chan os.Signal, 1))
	})
	return report, output
}

func TestGameStateCompleteWithResults(t *testing.T) {
	gameSandbox(t)
	pings := []scanner.PingResult{listeningTarget(t)}
	_, output := runGame(t, make(chan struct{}), pings, gameCheckpoint(t, pings), latencyDone, false)
	assertOutcome(t, "completed", output)
	if !strings.Contains(readFile(t, utils.GameListFile), "127.0.0.1") {
		t.Fatal("passed IP missing from list")
	}
	if _, err := os.Stat("clean_ips_list.txt"); !os.IsNotExist(err) {
		t.Fatal("game mode must not write speed mode files")
	}
}

func TestGameStateCompleteWithZeroResults(t *testing.T) {
	gameSandbox(t)
	os.WriteFile(utils.GameListFile, []byte("9.9.9.9\n"), 0644)
	pings := []scanner.PingResult{closedTarget(t)}
	report, output := runGame(t, make(chan struct{}), pings, gameCheckpoint(t, pings), latencyDone, false)
	if len(report.Results) != 0 {
		t.Fatalf("expected no results: %+v", report.Results)
	}
	assertOutcome(t, "completed", output)
	if strings.Contains(readFile(t, utils.GameListFile), "9.9.9.9") {
		t.Fatal("stale list was kept")
	}
}

func TestGameStateFailureRateNaming(t *testing.T) {
	gameSandbox(t)
	pings := []scanner.PingResult{listeningTarget(t)}
	_, output := runGame(t, make(chan struct{}), pings, gameCheckpoint(t, pings), latencyDone, false)
	report := readFile(t, utils.GameReportFile)
	if !strings.Contains(report, "Failure rate: 0%") || strings.Contains(report, "Packet loss") {
		t.Fatalf("TCP result is mislabelled:\n%s", report)
	}
	if !strings.Contains(output, "Fail ") || strings.Contains(output, "Loss") {
		t.Fatalf("TCP table is mislabelled:\n%s", output)
	}
}

func TestGameStateLatencyStoppedThenResumed(t *testing.T) {
	gameSandbox(t)
	pings := []scanner.PingResult{listeningTarget(t)}
	cp := scanner.NewCheckpoint(1, 8, []int{443}, 10, 1)
	cp.Game = true
	cp.ProgressIndex = 4
	cp.SetPingResults(pings)
	cp.Save()

	_, output := runGame(t, make(chan struct{}), pings, cp, latencyStopped, false)
	assertOutcome(t, "interrupted", output)

	saved := scanner.LoadCheckpoint()
	if !saved.Game || saved.Phase != scanner.PhasePing || saved.ProgressIndex != 4 || len(saved.GetPingResults()) != 1 {
		t.Fatalf("latency resume data lost: %+v", saved)
	}
	saved.ProgressIndex = saved.TotalIPs
	saved.MarkPingDone(saved.GetPingResults())
	_, output = runGame(t, make(chan struct{}), saved.GetPingResults(), saved, latencyDone, false)
	assertOutcome(t, "completed", output)
}

func TestGameStateQualityStoppedThenResumed(t *testing.T) {
	gameSandbox(t)
	first := listeningTarget(t)
	second := listeningTarget(t)
	second.Delay = 2 * time.Millisecond
	pings := []scanner.PingResult{first, second}
	cp := gameCheckpoint(t, pings)

	stop := make(chan struct{})
	time.AfterFunc(8*time.Second, func() { close(stop) })
	report, output := runGame(t, stop, pings, cp, latencyDone, false)
	if !report.Interrupted || len(report.Results) != 1 || len(report.NotTested) != 1 {
		t.Fatalf("unexpected report: %+v", report)
	}
	assertOutcome(t, "interrupted", output)
	saved := scanner.LoadCheckpoint()
	if !saved.Game || saved.Phase != scanner.PhaseSpeed {
		t.Fatalf("resume state lost: %+v", saved)
	}
	if strings.Count(readFile(t, utils.GameListFile), "127.0.0.1") != 1 {
		t.Fatal("untested IP listed as passed")
	}

	_, output = runGame(t, make(chan struct{}), saved.GetPingResults(), saved, latencyDone, false)
	assertOutcome(t, "completed", output)
}

func brokenCore(t *testing.T, script string) []scanner.PingResult {
	t.Helper()
	gameSandbox(t)
	os.Mkdir("config", 0755)
	os.Mkdir("xray", 0755)
	link := "vless://11111111-2222-3333-4444-555555555555@real-host.net:443?type=ws&security=tls&sni=real-host.net&path=%2F"
	if err := os.WriteFile("config/xray_config.txt", []byte(link), 0600); err != nil {
		t.Fatal(err)
	}
	if script != "" {
		if err := os.WriteFile("xray/xray", []byte(script), 0755); err != nil {
			t.Fatal(err)
		}
	}
	var pings []scanner.PingResult
	for i := 1; i <= 8; i++ {
		pings = append(pings, target(net.IPv4(10, 0, 0, byte(i)).String(), 443))
	}
	return pings
}

func TestGameStateConsecutiveAndXrayErrors(t *testing.T) {
	for name, script := range map[string]string{"core missing": "", "core exits": "#!/bin/sh\nexit 1\n"} {
		t.Run(name, func(t *testing.T) {
			pings := brokenCore(t, script)
			report, output := runGame(t, make(chan struct{}), pings, gameCheckpoint(t, pings), latencyDone, true)
			if len(report.Failed) != 5 || len(report.NotTested) != 3 {
				t.Fatalf("failed %d, not tested %d", len(report.Failed), len(report.NotTested))
			}
			assertOutcome(t, "incomplete", output)
		})
	}
}

func TestGameStateLatencyFailureAndEmptyRuns(t *testing.T) {
	for state, latency := range map[string]latencyState{"incomplete": latencyFailed, "interrupted": latencyStopped, "completed": latencyDone} {
		t.Run(state, func(t *testing.T) {
			gameSandbox(t)
			cp := gameCheckpoint(t, nil)
			output := capture(t, func() { finish(scanner.GameReport{}, cp, latency) })
			assertOutcome(t, state, output)
		})
	}
}

func TestGameStateSaveFailure(t *testing.T) {
	for name, blocked := range map[string]string{"report blocked": utils.GameReportFile, "list blocked": utils.GameListFile} {
		t.Run(name, func(t *testing.T) {
			gameSandbox(t)
			other := utils.GameListFile
			if blocked == other {
				other = utils.GameReportFile
			}
			previous := "# Status: interrupted\nprevious run\n"
			os.WriteFile(other, []byte(previous), 0644)
			os.Mkdir(blocked, 0755)
			cp := gameCheckpoint(t, []scanner.PingResult{target("1.1.1.1", 443)})
			output := capture(t, func() { finish(scanner.GameReport{}, cp, latencyDone) })
			if scanner.LoadCheckpoint() == nil || !strings.Contains(output, "Scan not finished") {
				t.Fatalf("checkpoint completed although results were not saved:\n%s", output)
			}
			if readFile(t, other) != previous {
				t.Fatalf("%s was changed:\n%s", other, readFile(t, other))
			}
			if strings.Contains(output, "saved to") || !strings.Contains(output, "Previous result files were not changed") {
				t.Fatalf("wrong save messages:\n%s", output)
			}
			if left, _ := filepath.Glob(".game_ips*"); left != nil {
				t.Fatalf("temporary files left: %v", left)
			}
		})
	}
}

func blockCheckpointWrites(t *testing.T) {
	t.Helper()
	if err := os.Mkdir("scan_checkpoint.json.tmp", 0755); err != nil {
		t.Fatal(err)
	}
}

func TestGameStateCheckpointUpdateFailure(t *testing.T) {
	gameSandbox(t)
	cp := gameCheckpoint(t, []scanner.PingResult{target("1.1.1.1", 443)})
	blockCheckpointWrites(t)
	output := capture(t, func() { finish(scanner.GameReport{}, cp, latencyDone) })
	assertOutcome(t, "incomplete", output)
}

func TestGameStateCheckpointAndSecondSaveFailure(t *testing.T) {
	gameSandbox(t)
	old := saveGameResults
	t.Cleanup(func() { saveGameResults = old })
	calls := 0
	saveGameResults = func(r scanner.GameReport, s utils.GameStatus, report, list string, showPort bool) error {
		calls++
		if calls > 1 {
			return errors.New("disk full")
		}
		return old(r, s, report, list, showPort)
	}
	cp := gameCheckpoint(t, []scanner.PingResult{target("1.1.1.1", 443)})
	blockCheckpointWrites(t)
	output := capture(t, func() { finish(scanner.GameReport{}, cp, latencyDone) })
	for _, file := range []string{utils.GameReportFile, utils.GameListFile} {
		if _, err := os.Stat(file); !os.IsNotExist(err) {
			t.Fatalf("%s still claims completion", file)
		}
	}
	if scanner.LoadCheckpoint() == nil || !strings.Contains(output, "Scan not finished") || !strings.Contains(output, "were removed") ||
		strings.Contains(output, "Previous result files were not changed") {
		t.Fatalf("unexpected state:\n%s", output)
	}
}

const (
	previousReport = "# Status: interrupted\nprevious report\n"
	previousList   = "# Scan status: interrupted\nprevious list\n"
)

func saveScenario(t *testing.T) *scanner.Checkpoint {
	t.Helper()
	gameSandbox(t)
	os.WriteFile(utils.GameReportFile, []byte(previousReport), 0644)
	os.WriteFile(utils.GameListFile, []byte(previousList), 0644)
	rename, remove := utils.GameFileRename, utils.GameFileRemove
	t.Cleanup(func() { utils.GameFileRename, utils.GameFileRemove = rename, remove })
	return gameCheckpoint(t, []scanner.PingResult{target("1.1.1.1", 443)})
}

func failBackupRemoval(at int) {
	remove, calls := utils.GameFileRemove, 0
	utils.GameFileRemove = func(path string) error {
		if strings.Contains(path, ".tmp-") {
			calls++
			if calls == at {
				return errors.New("backup is busy")
			}
		}
		return remove(path)
	}
}

func temporaryFiles(t *testing.T) []string {
	t.Helper()
	files, err := filepath.Glob(".game_ips*")
	if err != nil {
		t.Fatal(err)
	}
	return files
}

func finishScenario(t *testing.T, report scanner.GameReport, cp *scanner.Checkpoint) string {
	t.Helper()
	return capture(t, func() { finish(report, cp, latencyDone) })
}

func TestGameSaveCleanSuccess(t *testing.T) {
	cp := saveScenario(t)
	output := finishScenario(t, scanner.GameReport{}, cp)
	assertOutcome(t, "completed", output)
	if strings.Contains(output, "cleanup") || temporaryFiles(t) != nil {
		t.Fatalf("unexpected warning or leftovers %v:\n%s", temporaryFiles(t), output)
	}
}

func TestGameSaveBackupCleanupFailureIsNotASaveFailure(t *testing.T) {
	for name, at := range map[string]int{"first backup": 1, "second backup": 2} {
		t.Run(name, func(t *testing.T) {
			cp := saveScenario(t)
			failBackupRemoval(at)
			output := finishScenario(t, scanner.GameReport{}, cp)
			assertOutcome(t, "completed", output)
			left := temporaryFiles(t)
			if len(left) != 1 {
				t.Fatalf("backup not kept: %v", left)
			}
			want := []string{previousReport, previousList}[at-1]
			if readFile(t, left[0]) != want {
				t.Fatalf("wrong backup content: %q", readFile(t, left[0]))
			}
			for _, message := range []string{"Full report saved to", "backup cleanup failed", left[0], "backup is busy"} {
				if !strings.Contains(output, message) {
					t.Fatalf("missing %q:\n%s", message, output)
				}
			}
			for _, message := range []string{"Previous result files were not changed", "Error saving results"} {
				if strings.Contains(output, message) {
					t.Fatalf("contradicting %q:\n%s", message, output)
				}
			}
			for _, file := range []string{utils.GameReportFile, utils.GameListFile} {
				if strings.Contains(readFile(t, file), "previous") {
					t.Fatalf("%s was rolled back", file)
				}
			}
		})
	}
}

func TestGameSaveBackupCleanupFailureKeepsRealScanState(t *testing.T) {
	cp := saveScenario(t)
	failBackupRemoval(2)
	report := scanner.GameReport{Interrupted: true, NotTested: []scanner.PingResult{target("1.1.1.1", 443)}}
	output := finishScenario(t, report, cp)
	assertOutcome(t, "interrupted", output)
}

func TestGameSaveCommitFailure(t *testing.T) {
	cp := saveScenario(t)
	rename := utils.GameFileRename
	utils.GameFileRename = func(from, to string) error {
		if to == utils.GameListFile {
			return errors.New("replace refused")
		}
		return rename(from, to)
	}
	output := finishScenario(t, scanner.GameReport{}, cp)
	if readFile(t, utils.GameReportFile) != previousReport || readFile(t, utils.GameListFile) != previousList {
		t.Fatal("rollback did not restore the previous files")
	}
	if scanner.LoadCheckpoint() == nil || !strings.Contains(output, "Scan not finished") ||
		!strings.Contains(output, "replace refused") || !strings.Contains(output, "Previous result files were not changed") ||
		strings.Contains(output, "saved to") || temporaryFiles(t) != nil {
		t.Fatalf("wrong outcome %v:\n%s", temporaryFiles(t), output)
	}
}

func TestGameSaveRollbackFailure(t *testing.T) {
	cp := saveScenario(t)
	rename, reportRenames := utils.GameFileRename, 0
	utils.GameFileRename = func(from, to string) error {
		if to == utils.GameListFile {
			return errors.New("replace refused")
		}
		if to == utils.GameReportFile {
			reportRenames++
			if reportRenames > 1 {
				return errors.New("restore refused")
			}
		}
		return rename(from, to)
	}
	output := finishScenario(t, scanner.GameReport{}, cp)
	for _, message := range []string{"replace refused", "restore refused", "could not be fully restored", "may not match", "Scan not finished"} {
		if !strings.Contains(output, message) {
			t.Fatalf("missing %q:\n%s", message, output)
		}
	}
	if strings.Contains(output, "Previous result files were not changed") || strings.Contains(output, "saved to") {
		t.Fatalf("false claim:\n%s", output)
	}
	if scanner.LoadCheckpoint() == nil {
		t.Fatal("checkpoint was completed")
	}
	if _, err := os.Stat(utils.GameReportFile); !os.IsNotExist(err) {
		t.Fatal("a misleading report remains")
	}
	left := temporaryFiles(t)
	if readFile(t, utils.GameListFile) != previousList || len(left) != 1 || readFile(t, left[0]) != previousReport {
		t.Fatalf("unexpected files: %v", left)
	}
}

func TestGameSaveRewriteWithCleanupFailureStaysIncomplete(t *testing.T) {
	cp := saveScenario(t)
	blockCheckpointWrites(t)
	failBackupRemoval(3)
	output := finishScenario(t, scanner.GameReport{}, cp)
	assertOutcome(t, "incomplete", output)
	if !strings.Contains(output, "backup cleanup failed") || strings.Contains(output, "Error saving results") {
		t.Fatalf("wrong messages:\n%s", output)
	}
}