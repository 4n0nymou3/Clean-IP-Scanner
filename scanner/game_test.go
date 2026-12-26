package scanner

import (
	"encoding/binary"
	"io"
	"net"
	"testing"
	"time"
)

func gamePing(ip string, port int, delay time.Duration) PingResult {
	return PingResult{IP: &net.IPAddr{IP: net.ParseIP(ip)}, Port: port, Sended: 4, Received: 4, Delay: delay}
}

func okSample(ms int) gameSample {
	return gameSample{rtt: time.Duration(ms) * time.Millisecond, ok: true}
}

func TestAnalyzeGameSamples(t *testing.T) {
	res := analyzeGameSamples(gamePing("1.1.1.1", 443, 0), []gameSample{okSample(100), okSample(120), {}, okSample(110)}, true)
	if res.Sent != 4 || res.Received != 3 || res.LossRate != 0.25 {
		t.Fatalf("unexpected counts: %+v", res)
	}
	if res.Ping != 110 || res.Jitter != 15 || res.P95 != 120 {
		t.Fatalf("unexpected timing: %+v", res)
	}
}

func TestAnalyzeGameSamplesWithoutReplies(t *testing.T) {
	res := analyzeGameSamples(gamePing("1.1.1.1", 443, 0), []gameSample{{}, {}}, false)
	if res.Received != 0 || res.Score != 0 || res.LossRate != 1 {
		t.Fatalf("unexpected result: %+v", res)
	}
}

func TestGameScorePenalizesJitterAndLoss(t *testing.T) {
	stable := gameScore(80, 2, 85, 0)
	jittery := gameScore(80, 25, 140, 0)
	lossy := gameScore(80, 2, 85, 5)
	if stable <= jittery || stable <= lossy {
		t.Fatalf("stable=%d jittery=%d lossy=%d", stable, jittery, lossy)
	}
	if gameScore(5000, 5000, 9000, 100) != 0 {
		t.Fatal("score must not go below zero")
	}
}

func TestSelectGameCandidatesPrefersUniqueLowDelayIPs(t *testing.T) {
	in := []PingResult{
		gamePing("1.1.1.1", 443, 30*time.Millisecond),
		gamePing("1.1.1.1", 8443, 10*time.Millisecond),
		gamePing("2.2.2.2", 443, 50*time.Millisecond),
		gamePing("3.3.3.3", 443, 20*time.Millisecond),
	}
	got := selectGameCandidates(in, 3)
	if len(got) != 3 || got[0].Port != 8443 || got[1].IP.String() != "3.3.3.3" || got[2].IP.String() != "2.2.2.2" {
		t.Fatalf("unexpected candidates: %+v", got)
	}
}

func TestRankGameResultsPutsUDPFirstAndCapsOthers(t *testing.T) {
	results := []GameResult{{Score: 100}, {Score: 60, UDP: true}, {Score: 80, UDP: true}}
	capNoUDPScores(results)
	rankGameResults(results)
	if results[0].Score != 80 || results[1].Score != 60 || results[2].Score != gameNoUDPScoreCap {
		t.Fatalf("unexpected order: %+v", results)
	}
}

func TestRunGameSearchDiscardsInterruptedCandidate(t *testing.T) {
	stop := make(chan struct{})
	calls := 0
	probe := func(_ <-chan struct{}, _ PingResult) ([]gameSample, bool) {
		calls++
		if calls == 2 {
			close(stop)
		}
		return []gameSample{okSample(50)}, true
	}
	candidates := []PingResult{gamePing("1.1.1.1", 443, 0), gamePing("2.2.2.2", 443, 0), gamePing("3.3.3.3", 443, 0)}
	report := runGameSearch(stop, candidates, probe, nil)
	if !report.Interrupted || report.Tested != 1 || len(report.Results) != 1 || calls != 2 {
		t.Fatalf("unexpected report: %+v calls=%d", report, calls)
	}
}

func fakeSocksUDP(t *testing.T) *xraySocksInfo {
	relay, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.ParseIP("127.0.0.1")})
	if err != nil {
		t.Fatal(err)
	}
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		listener.Close()
		relay.Close()
	})
	go func() {
		for {
			conn, err := listener.Accept()
			if err != nil {
				return
			}
			go func() {
				defer conn.Close()
				buffer := make([]byte, 16)
				io.ReadFull(conn, buffer[:3])
				conn.Write([]byte{5, 0})
				io.ReadFull(conn, buffer[:10])
				reply := []byte{5, 0, 0, 1, 127, 0, 0, 1}
				reply = binary.BigEndian.AppendUint16(reply, uint16(relay.LocalAddr().(*net.UDPAddr).Port))
				conn.Write(reply)
				io.Copy(io.Discard, conn)
			}()
		}
	}()
	go func() {
		buffer := make([]byte, 2048)
		count := 0
		for {
			n, addr, err := relay.ReadFromUDP(buffer)
			if err != nil {
				return
			}
			count++
			if count%10 == 0 {
				continue
			}
			offset := 7 + int(buffer[4])
			response := append([]byte(nil), buffer[:offset]...)
			message := append([]byte(nil), buffer[offset:n]...)
			binary.BigEndian.PutUint16(message, stunResponseType)
			relay.WriteToUDP(append(response, message...), addr)
		}
	}()
	address := listener.Addr().(*net.TCPAddr)
	return &xraySocksInfo{Address: "127.0.0.1", Port: address.Port}
}

func TestUDPGameSamplesMeasureLossThroughSocks(t *testing.T) {
	oldInterval, oldTimeout := gameInterval, gameUDPTimeout
	gameInterval, gameUDPTimeout = time.Millisecond, 200*time.Millisecond
	defer func() { gameInterval, gameUDPTimeout = oldInterval, oldTimeout }()

	samples := udpGameSamples(make(chan struct{}), fakeSocksUDP(t))
	if len(samples) != gameSamples {
		t.Fatalf("sent %d samples", len(samples))
	}
	res := analyzeGameSamples(gamePing("1.1.1.1", 443, 0), samples, true)
	if res.Received != 36 {
		t.Fatalf("received %d, want 36", res.Received)
	}
}

func TestCheckpointKeepsGameFlag(t *testing.T) {
	t.Chdir(t.TempDir())
	cp := NewCheckpoint(2, 8, []int{443}, 10, 1)
	cp.Game = true
	cp.Save()
	loaded := LoadCheckpoint()
	if loaded == nil || !loaded.Game {
		t.Fatalf("game flag was not restored: %+v", loaded)
	}
}