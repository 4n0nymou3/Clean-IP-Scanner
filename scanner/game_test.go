package scanner

import (
	"context"
	"encoding/binary"
	"errors"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"runtime"
	"sync"
	"testing"
	"time"
)

func gamePing(ip string, port int, delay time.Duration) PingResult {
	return PingResult{IP: &net.IPAddr{IP: net.ParseIP(ip)}, Port: port, Sended: 4, Received: 4, Delay: delay}
}

func okSample(ms int) gameSample {
	return gameSample{rtt: time.Duration(ms) * time.Millisecond, ok: true}
}

func pattern(count int, value func(i int) gameSample) []gameSample {
	samples := make([]gameSample, count)
	for i := range samples {
		samples[i] = value(i)
	}
	return samples
}

func measured(ip string, method GameMethod, udp UDPStatus, value func(i int) gameSample) GameResult {
	return analyzeGameSamples(gamePing(ip, 443, 0), gameMeasurement{samples: pattern(gameSamples, value), method: method, udp: udp})
}

func fastGameTimings(t *testing.T) {
	interval, udp, warm, tcp := gameInterval, gameUDPTimeout, gameWarmupTimeout, gameTCPTimeout
	gameInterval, gameUDPTimeout, gameWarmupTimeout, gameTCPTimeout = time.Millisecond, 150*time.Millisecond, 150*time.Millisecond, 200*time.Millisecond
	t.Cleanup(func() {
		gameInterval, gameUDPTimeout, gameWarmupTimeout, gameTCPTimeout = interval, udp, warm, tcp
	})
}

func stunMessage(request []byte) []byte {
	message := append([]byte(nil), request[:stunHeaderSize]...)
	binary.BigEndian.PutUint16(message, stunResponseType)
	binary.BigEndian.PutUint16(message[2:], 12)
	return append(message, 0x00, 0x20, 0x00, 0x08, 0, 1, 0x11, 0x22, 1, 2, 3, 4)
}

type fakeSocks struct {
	refuseUDP bool
	stun      func(host string, seq int) string
	httpAddr  string
	associate func(net.Conn)
}

func (f fakeSocks) start(t *testing.T) *xraySocksInfo {
	t.Helper()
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
			go f.serve(conn, relay.LocalAddr().(*net.UDPAddr).Port)
		}
	}()
	go f.serveUDP(relay)
	return &xraySocksInfo{Address: "127.0.0.1", Port: listener.Addr().(*net.TCPAddr).Port}
}

func (f fakeSocks) serve(conn net.Conn, relayPort int) {
	defer conn.Close()
	head := make([]byte, 3)
	if _, err := io.ReadFull(conn, head); err != nil {
		return
	}
	conn.Write([]byte{5, 0})
	request := make([]byte, 4)
	if _, err := io.ReadFull(conn, request); err != nil {
		return
	}
	if _, _, err := readSocksAddress(conn, request[3]); err != nil {
		return
	}
	if request[1] == 3 {
		if f.associate != nil {
			f.associate(conn)
			return
		}
		if f.refuseUDP {
			conn.Write([]byte{5, 7, 0, 1, 0, 0, 0, 0, 0, 0})
			return
		}
		reply := []byte{5, 0, 0, 1, 127, 0, 0, 1}
		conn.Write(binary.BigEndian.AppendUint16(reply, uint16(relayPort)))
		io.Copy(io.Discard, conn)
		return
	}
	if f.httpAddr == "" {
		conn.Write([]byte{5, 1, 0, 1, 0, 0, 0, 0, 0, 0})
		return
	}
	upstream, err := net.Dial("tcp", f.httpAddr)
	if err != nil {
		return
	}
	defer upstream.Close()
	conn.Write([]byte{5, 0, 0, 1, 127, 0, 0, 1, 0, 0})
	go io.Copy(upstream, conn)
	io.Copy(conn, upstream)
}

func (f fakeSocks) serveUDP(relay *net.UDPConn) {
	buffer := make([]byte, 2048)
	seen := make(map[string]int)
	for {
		n, addr, err := relay.ReadFromUDP(buffer)
		if err != nil {
			return
		}
		host := string(buffer[5 : 5+int(buffer[4])])
		seq := seen[host]
		seen[host]++
		action := "reply"
		if f.stun != nil {
			action = f.stun(host, seq)
		}
		if action == "drop" {
			continue
		}
		offset := 7 + int(buffer[4])
		response := append([]byte(nil), buffer[:offset]...)
		message := stunMessage(buffer[offset:n])
		switch action {
		case "badid":
			message[10] ^= 0xff
		case "badtype":
			binary.BigEndian.PutUint16(message, 0x0111)
		case "short":
			message = message[:8]
		}
		if action == "late" {
			late := append(response, message...)
			time.AfterFunc(2*gameUDPTimeout, func() { relay.WriteToUDP(late, addr) })
			continue
		}
		relay.WriteToUDP(append(response, message...), addr)
	}
}

func TestUDPStatusThroughSocks(t *testing.T) {
	fastGameTimings(t)
	lose := func(drop func(seq int) bool) func(string, int) string {
		return func(_ string, seq int) string {
			if seq > 0 && drop(seq) {
				return "drop"
			}
			return "reply"
		}
	}
	always := func(action string) func(string, int) string {
		return func(string, int) string { return action }
	}
	cases := []struct {
		name     string
		socks    fakeSocks
		status   UDPStatus
		received int
	}{
		{"all replies", fakeSocks{}, UDPWorking, 40},
		{"ninety percent", fakeSocks{stun: lose(func(s int) bool { return s%10 == 0 })}, UDPDegraded, 36},
		{"half", fakeSocks{stun: lose(func(s int) bool { return s%2 == 0 })}, UDPDegraded, 20},
		{"one reply", fakeSocks{stun: lose(func(s int) bool { return s != 1 })}, UDPUnknown, 1},
		{"no reply", fakeSocks{stun: always("drop")}, UDPUnknown, 0},
		{"refused", fakeSocks{refuseUDP: true}, UDPUnsupported, 0},
		{"first server down", fakeSocks{stun: func(host string, _ int) string {
			if host == "stun.cloudflare.com" {
				return "drop"
			}
			return "reply"
		}}, UDPWorking, 40},
		{"first server dies after warm-up", fakeSocks{stun: func(host string, seq int) string {
			if host == "stun.cloudflare.com" && seq > 0 {
				return "drop"
			}
			return "reply"
		}}, UDPWorking, 40},
		{"wrong transaction id", fakeSocks{stun: always("badid")}, UDPUnknown, 0},
		{"error response type", fakeSocks{stun: always("badtype")}, UDPUnknown, 0},
		{"truncated response", fakeSocks{stun: always("short")}, UDPUnknown, 0},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			outcome, err := udpGameSamples(context.Background(), c.socks.start(t))
			if err != nil {
				t.Fatal(err)
			}
			samples, status := outcome.samples, outcome.status
			if status != c.status || receivedCount(samples) != c.received {
				t.Fatalf("status %v received %d, want %v %d", status, receivedCount(samples), c.status, c.received)
			}
		})
	}
}

func TestUDPThresholdBoundary(t *testing.T) {
	build := func(received int) []gameSample {
		return pattern(40, func(i int) gameSample {
			if i < received {
				return okSample(50)
			}
			return gameSample{}
		})
	}
	for received, want := range map[int]UDPStatus{40: UDPWorking, 38: UDPWorking, 37: UDPDegraded, 4: UDPDegraded, 3: UDPUnknown, 0: UDPUnknown} {
		if got := classifyUDP(build(received)); got != want {
			t.Fatalf("received %d: %v, want %v", received, got, want)
		}
	}
}

func TestUDPTimeoutCountsLateRepliesAsLost(t *testing.T) {
	fastGameTimings(t)
	gameInterval = 10 * time.Millisecond
	info := fakeSocks{stun: func(_ string, seq int) string {
		if seq == 1 {
			return "late"
		}
		return "reply"
	}}.start(t)
	outcome, err := udpGameSamples(context.Background(), info)
	if err != nil {
		t.Fatal(err)
	}
	samples, status := outcome.samples, outcome.status
	if len(samples) != gameSamples || samples[0].ok || receivedCount(samples) != gameSamples-1 || status != UDPWorking {
		t.Fatalf("late reply handling: %d samples, %d received", len(samples), receivedCount(samples))
	}
}

func TestUDPCancelReturnsQuicklyWithoutLeaks(t *testing.T) {
	info := fakeSocks{stun: func(_ string, seq int) string {
		if seq == 0 {
			return "reply"
		}
		return "drop"
	}}.start(t)
	before := runtime.NumGoroutine()
	ctx, cancel := context.WithTimeout(context.Background(), 300*time.Millisecond)
	defer cancel()
	start := time.Now()
	_, err := measureThroughSocks(ctx, info)
	if !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("unexpected error: %v", err)
	}
	if time.Since(start) > time.Second {
		t.Fatalf("cancel took %v", time.Since(start))
	}
	time.Sleep(100 * time.Millisecond)
	if after := runtime.NumGoroutine(); after > before+1 {
		t.Fatalf("goroutines %d -> %d", before, after)
	}
}

func TestUDPCancelDuringWarmUp(t *testing.T) {
	info := fakeSocks{stun: func(string, int) string { return "drop" }}.start(t)
	ctx, cancel := context.WithTimeout(context.Background(), 100*time.Millisecond)
	defer cancel()
	start := time.Now()
	udpGameSamples(ctx, info)
	if time.Since(start) > time.Second {
		t.Fatalf("cancel took %v", time.Since(start))
	}
}

func TestTunnelFallbackIsMarkedAsTCP(t *testing.T) {
	fastGameTimings(t)
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusNoContent)
	}))
	defer server.Close()
	for name, socks := range map[string]fakeSocks{
		"unsupported": {refuseUDP: true, httpAddr: server.Listener.Addr().String()},
		"unknown":     {stun: func(string, int) string { return "drop" }, httpAddr: server.Listener.Addr().String()},
	} {
		m, err := measureThroughSocks(context.Background(), socks.start(t))
		if err != nil {
			t.Fatal(err)
		}
		want := UDPUnknown
		if name == "unsupported" {
			want = UDPUnsupported
		}
		if m.method != GameMethodTunnel || m.udp != want || receivedCount(m.samples) != gameSamples {
			t.Fatalf("%s: method %s udp %v received %d", name, m.method, m.udp, receivedCount(m.samples))
		}
	}
}

func TestDeadTunnelGivesNoSamples(t *testing.T) {
	fastGameTimings(t)
	m, err := measureThroughSocks(context.Background(), fakeSocks{stun: func(string, int) string { return "drop" }}.start(t))
	if err != nil || len(m.samples) != 0 {
		t.Fatalf("samples %d err %v", len(m.samples), err)
	}
}

func TestSequentialSamplesStopsDeadTarget(t *testing.T) {
	fastGameTimings(t)
	calls := 0
	samples, err := sequentialSamples(context.Background(), func() bool { calls++; return false })
	if err != nil || samples != nil || calls != gameDeadAfter {
		t.Fatalf("calls %d samples %d err %v", calls, len(samples), err)
	}
}

func TestAnalyzeGameSamples(t *testing.T) {
	res := analyzeGameSamples(gamePing("1.1.1.1", 443, 0), gameMeasurement{samples: []gameSample{okSample(100), okSample(120), {}, okSample(110)}})
	if res.Sent != 4 || res.Received != 3 || res.MissRate != 0.25 || res.Average != 110 || res.Jitter != 15 || res.P95 != 120 {
		t.Fatalf("unexpected result: %+v", res)
	}
}

func TestScoreIsMonotonicAndBounded(t *testing.T) {
	if gameScore(40, 2, 45, 0) != 100 || gameScore(5000, 500, 9000, 100) != 0 {
		t.Fatal("score bounds are wrong")
	}
	for name, score := range map[string]func(v float64) int{
		"average": func(v float64) int { return gameScore(v, 5, v, 0) },
		"jitter":  func(v float64) int { return gameScore(80, v, 90, 0) },
		"p95":     func(v float64) int { return gameScore(80, 5, 80+v, 0) },
		"loss":    func(v float64) int { return gameScore(80, 5, 90, v) },
	} {
		previous := score(0)
		for v := 1.0; v <= 600; v++ {
			current := score(v)
			if current > previous {
				t.Fatalf("%s: score rose at %v", name, v)
			}
			previous = current
		}
	}
	for name, score := range map[string]int{
		"jitter": gameScore(40, 40, 50, 0),
		"spikes": gameScore(40, 5, 400, 0),
		"loss":   gameScore(40, 2, 45, 12),
	} {
		if score >= 70 || name == "loss" && score >= GameEligibleScore {
			t.Fatalf("%s hidden by low ping: %d", name, score)
		}
	}
}

func TestRankingScenarios(t *testing.T) {
	steady := func(ms int) func(int) gameSample {
		return func(int) gameSample { return okSample(ms) }
	}
	jittery := measured("1.0.0.1", GameMethodUDP, UDPWorking, func(i int) gameSample { return okSample(30 + (i%2)*80) })
	medium := measured("1.0.0.2", GameMethodUDP, UDPWorking, steady(110))
	lossy := measured("1.0.0.3", GameMethodUDP, UDPDegraded, func(i int) gameSample {
		if i%4 == 0 {
			return gameSample{}
		}
		return okSample(30)
	})
	spiky := measured("1.0.0.4", GameMethodUDP, UDPWorking, func(i int) gameSample {
		if i >= 36 {
			return okSample(500)
		}
		return okSample(50)
	})
	best := measured("1.0.0.5", GameMethodUDP, UDPWorking, steady(45))
	tcp := measured("1.0.0.6", GameMethodTunnel, UDPUnknown, steady(10))
	single := gameMeasurement{samples: pattern(40, func(i int) gameSample {
		if i == 0 {
			return okSample(10)
		}
		return gameSample{}
	})}
	one := analyzeGameSamples(gamePing("1.0.0.7", 443, 0), single)
	if one.Score != 0 || one.Eligible() || classifyUDP(single.samples) != UDPUnknown {
		t.Fatalf("one reply scored %d", one.Score)
	}

	results := []GameResult{tcp, lossy, spiky, jittery, medium, best}
	rankGameResults(results)
	want := []string{"1.0.0.5", "1.0.0.2"}
	for i, ip := range want {
		if results[i].IP.String() != ip {
			t.Fatalf("rank %d is %s", i, results[i].IP)
		}
	}
	if results[len(results)-1].Method != GameMethodTunnel {
		t.Fatal("TCP results must form their own group after UDP")
	}
	report := GameReport{Results: results}
	if len(report.Group(true)) != 5 || len(report.Top(false)) != 1 {
		t.Fatal("groups are mixed")
	}
	for _, r := range report.Top(true) {
		if r.IP.String() == "1.0.0.3" {
			t.Fatal("25% loss must not be in the top list")
		}
	}
}

func TestRankingTieIsDeterministic(t *testing.T) {
	a := measured("2.0.0.2", GameMethodUDP, UDPWorking, func(int) gameSample { return okSample(60) })
	b := measured("2.0.0.1", GameMethodUDP, UDPWorking, func(int) gameSample { return okSample(60) })
	for _, in := range [][]GameResult{{a, b}, {b, a}} {
		rankGameResults(in)
		if in[0].IP.String() != "2.0.0.1" {
			t.Fatalf("tie order: %s first", in[0].IP)
		}
	}
}

func TestSelectGameCandidatesAndScreened(t *testing.T) {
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
	rest := screenedOnly(in, got)
	if len(rest) != 1 || rest[0].Port != 443 || rest[0].IP.String() != "1.1.1.1" {
		t.Fatalf("unexpected rest: %+v", rest)
	}
}

func searchCandidates(n int) []PingResult {
	var out []PingResult
	for i := 1; i <= n; i++ {
		out = append(out, gamePing(net.IPv4(10, 0, 0, byte(i)).String(), 443, 0))
	}
	return out
}

func goodMeasurement() gameMeasurement {
	return gameMeasurement{samples: []gameSample{okSample(50)}, method: GameMethodTCP}
}

func TestSearchStatus(t *testing.T) {
	ok := func(context.Context, PingResult) (gameMeasurement, error) { return goodMeasurement(), nil }
	silent := func(context.Context, PingResult) (gameMeasurement, error) { return gameMeasurement{}, nil }
	broken := func(context.Context, PingResult) (gameMeasurement, error) {
		return gameMeasurement{}, errors.New("core failed")
	}

	if r := runGameSearch(context.Background(), searchCandidates(3), ok, nil); !r.Complete() || len(r.Results) != 3 {
		t.Fatalf("normal: %+v", r)
	}
	if r := runGameSearch(context.Background(), searchCandidates(3), silent, nil); !r.Complete() || len(r.NoResponse) != 3 {
		t.Fatalf("zero results must be complete: %+v", r)
	}
	if r := runGameSearch(context.Background(), nil, ok, nil); !r.Complete() {
		t.Fatalf("empty list: %+v", r)
	}
	if r := runGameSearch(context.Background(), searchCandidates(20), broken, nil); r.Complete() || r.Interrupted || len(r.Failed) != gameErrorLimit || len(r.NotTested) != 15 {
		t.Fatalf("local errors: %+v", r)
	}

	attempts := 0
	flaky := func(context.Context, PingResult) (gameMeasurement, error) {
		attempts++
		if attempts == 1 {
			return gameMeasurement{}, errors.New("temporary")
		}
		return goodMeasurement(), nil
	}
	if r := runGameSearch(context.Background(), searchCandidates(1), flaky, nil); !r.Complete() || len(r.Results) != 1 {
		t.Fatalf("retry: %+v", r)
	}

	ctx, cancel := context.WithCancel(context.Background())
	var mu sync.Mutex
	calls := 0
	stopping := func(c context.Context, _ PingResult) (gameMeasurement, error) {
		mu.Lock()
		defer mu.Unlock()
		calls++
		if calls == 2 {
			cancel()
			return gameMeasurement{}, c.Err()
		}
		return goodMeasurement(), nil
	}
	r := runGameSearch(ctx, searchCandidates(3), stopping, nil)
	if !r.Interrupted || r.Complete() || len(r.Results) != 1 || len(r.NotTested) != 2 || calls != 2 {
		t.Fatalf("interrupt: %+v calls %d", r, calls)
	}

	ctx, cancel = context.WithCancel(context.Background())
	last := func(context.Context, PingResult) (gameMeasurement, error) {
		cancel()
		return goodMeasurement(), nil
	}
	if r := runGameSearch(ctx, searchCandidates(1), last, nil); !r.Complete() {
		t.Fatalf("stop after the last measurement: %+v", r)
	}
}

func TestCheckpointKeepsGameFlag(t *testing.T) {
	t.Chdir(t.TempDir())
	cp := NewCheckpoint(2, 8, []int{443}, 10, 1)
	cp.Game = true
	cp.Save()
	if loaded := LoadCheckpoint(); loaded == nil || !loaded.Game {
		t.Fatalf("game flag was not restored: %+v", loaded)
	}
}