package scanner

import (
	"context"
	"encoding/binary"
	"errors"
	"io"
	"net"
	"os"
	"strings"
	"sync"
	"syscall"
	"testing"
	"time"
)

func raw(reply ...byte) func(net.Conn) {
	return func(c net.Conn) {
		c.Write(reply)
		c.(*net.TCPConn).CloseWrite()
		io.Copy(io.Discard, c)
	}
}

func TestSocksReplyCodesAndMalformedReplies(t *testing.T) {
	fastGameTimings(t)
	failure := func(code byte) func(net.Conn) { return raw(5, code, 0, 1, 0, 0, 0, 0, 0, 0) }
	cases := []struct {
		name  string
		reply func(net.Conn)
		want  UDPStatus
		note  string
	}{
		{"rep 01", failure(0x01), UDPUnknown, "0x01: general"},
		{"rep 02", failure(0x02), UDPUnknown, "0x02: not allowed by ruleset"},
		{"rep 03", failure(0x03), UDPUnknown, "0x03: network unreachable"},
		{"rep 04", failure(0x04), UDPUnknown, "0x04: host unreachable"},
		{"rep 05", failure(0x05), UDPUnknown, "0x05: connection refused"},
		{"rep 06", failure(0x06), UDPUnknown, "0x06: TTL expired"},
		{"rep 07", failure(0x07), UDPUnsupported, "0x07: command not supported"},
		{"rep 08", failure(0x08), UDPUnknown, "0x08: address type not supported"},
		{"rep unknown", failure(0x55), UDPUnknown, "unknown reply code"},
		{"closed before reply", raw(), UDPUnknown, "EOF"},
		{"partial head", raw(5, 7), UDPUnknown, "EOF"},
		{"partial address", raw(5, 0, 0, 1, 127, 0), UDPUnknown, "incomplete"},
		{"missing port", raw(5, 0, 0, 1, 127, 0, 0, 1), UDPUnknown, "incomplete"},
		{"zero port", raw(5, 0, 0, 1, 127, 0, 0, 1, 0, 0), UDPUnknown, "port 0"},
		{"bad address type", raw(5, 0, 0, 9, 127, 0, 0, 1, 0, 80), UDPUnknown, "address type"},
		{"bad version", raw(4, 7, 0, 1, 0, 0, 0, 0, 0, 0), UDPUnknown, "version"},
		{"bad reserved", raw(5, 7, 1, 1, 0, 0, 0, 0, 0, 0), UDPUnknown, "reserved"},
		{"timeout", func(c net.Conn) { io.Copy(io.Discard, c) }, UDPUnknown, "timeout"},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			outcome, err := udpGameSamples(context.Background(), fakeSocks{associate: c.reply}.start(t))
			if err != nil {
				t.Fatal(err)
			}
			if outcome.status != c.want || !strings.Contains(outcome.note, c.note) {
				t.Fatalf("status %v note %q, want %v %q", outcome.status, outcome.note, c.want, c.note)
			}
		})
	}
}

func TestValidSocksRepliesForEveryAddressType(t *testing.T) {
	for name, reply := range map[string][]byte{
		"ipv4":   {5, 0, 0, 1, 127, 0, 0, 1, 0x1f, 0x90},
		"ipv6":   append(append([]byte{5, 0, 0, 4}, net.ParseIP("::1").To16()...), 0x1f, 0x90),
		"domain": append(append([]byte{5, 0, 0, 3, 9}, "localhost"...), 0x1f, 0x90),
	} {
		client, server := net.Pipe()
		go func() {
			io.ReadFull(server, make([]byte, 3))
			server.Write([]byte{5, 0})
			io.ReadFull(server, make([]byte, 10))
			server.Write(reply)
		}()
		host, port, err := socksHandshake(client, &xraySocksInfo{})
		client.Close()
		server.Close()
		if err != nil || host == "" || port != 8080 {
			t.Fatalf("%s: host %q port %d err %v", name, host, port, err)
		}
	}
}

func socksWrap(header []byte, message []byte) []byte {
	return append(append([]byte(nil), header...), message...)
}

func TestUDPDatagramAndStunValidation(t *testing.T) {
	id := [12]byte{1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12}
	request := binary.BigEndian.AppendUint16(nil, stunRequestType)
	request = binary.BigEndian.AppendUint16(request, 0)
	request = binary.BigEndian.AppendUint32(request, stunMagicCookie)
	request = append(request, id[:]...)
	good := stunMessage(request)

	ipv4 := []byte{0, 0, 0, 1, 1, 2, 3, 4, 0x0d, 0x96}
	ipv6 := append(append([]byte{0, 0, 0, 4}, net.ParseIP("2001:db8::1").To16()...), 0x0d, 0x96)
	domain := append(append([]byte{0, 0, 0, 3, 4}, "stun"...), 0x0d, 0x96)
	for name, header := range map[string][]byte{"ipv4": ipv4, "ipv6": ipv6, "domain": domain} {
		if got, ok := parseStunReply(socksWrap(header, good)); !ok || got != id {
			t.Fatalf("%s reply rejected", name)
		}
	}

	change := func(edit func(m []byte) []byte) []byte {
		return socksWrap(ipv4, edit(append([]byte(nil), good...)))
	}
	bad := map[string][]byte{
		"reserved first":     socksWrap([]byte{1, 0, 0, 1, 1, 2, 3, 4, 0, 80}, good),
		"reserved second":    socksWrap([]byte{0, 1, 0, 1, 1, 2, 3, 4, 0, 80}, good),
		"fragment":           socksWrap([]byte{0, 0, 1, 1, 1, 2, 3, 4, 0, 80}, good),
		"address type":       socksWrap([]byte{0, 0, 0, 2, 1, 2, 3, 4, 0, 80}, good),
		"short address":      {0, 0, 0, 1, 1, 2},
		"short ipv6":         {0, 0, 0, 4, 1, 2, 3, 4},
		"short port":         {0, 0, 0, 1, 1, 2, 3, 4, 0},
		"zero port":          socksWrap([]byte{0, 0, 0, 1, 1, 2, 3, 4, 0, 0}, good),
		"empty domain":       socksWrap([]byte{0, 0, 0, 3, 0, 0, 80}, good),
		"magic cookie":       change(func(m []byte) []byte { m[4] ^= 0xff; return m }),
		"message type":       change(func(m []byte) []byte { m[1] = 0x11; return m }),
		"length":             change(func(m []byte) []byte { m[3] = 40; return m }),
		"attribute overflow": change(func(m []byte) []byte { m[23] = 200; return m }),
		"attribute cut": change(func(m []byte) []byte {
			m = m[:len(m)-4]
			m[3] = 8
			return m
		}),
		"attribute header cut": change(func(m []byte) []byte {
			m = append(m, 0, 1)
			m[3] = 14
			return m
		}),
		"no mapped address": change(func(m []byte) []byte { m[21] = 0x22; return m }),
		"bad family":        change(func(m []byte) []byte { m[25] = 9; return m }),
		"header only": change(func(m []byte) []byte {
			m = m[:stunHeaderSize]
			m[3] = 0
			return m
		}),
		"random": []byte("this is not a socks datagram at all"),
		"empty":  {},
	}
	for name, datagram := range bad {
		if _, ok := parseStunReply(datagram); ok {
			t.Fatalf("%s was accepted", name)
		}
	}
	if got, ok := parseStunReply(change(func(m []byte) []byte { m[8] ^= 0xff; return m })); ok && got == id {
		t.Fatal("wrong transaction id matched the request")
	}
}

type scriptedConn struct {
	mu          sync.Mutex
	writes      int
	write       func(n int) (short bool, err error)
	answer      func(request []byte) []byte
	deadlineErr error
	readErr     error
	replies     chan []byte
	wake        chan struct{}
	expired     bool
}

func newScriptedConn() *scriptedConn {
	return &scriptedConn{replies: make(chan []byte, 200), wake: make(chan struct{}, 200)}
}

func (c *scriptedConn) Write(p []byte) (int, error) {
	c.mu.Lock()
	c.writes++
	n := c.writes
	c.mu.Unlock()
	if c.write != nil {
		short, err := c.write(n)
		if err != nil {
			return 0, err
		}
		if short {
			return len(p) - 1, nil
		}
	}
	if c.answer != nil {
		offset := 7 + int(p[4])
		c.replies <- socksWrap(p[:offset], c.answer(p[offset:]))
	}
	return len(p), nil
}

func (c *scriptedConn) Read(p []byte) (int, error) {
	if c.readErr != nil {
		time.Sleep(time.Millisecond)
		c.mu.Lock()
		expired := c.expired
		c.mu.Unlock()
		if !expired {
			return 0, c.readErr
		}
		return 0, os.ErrDeadlineExceeded
	}
	for {
		c.mu.Lock()
		expired := c.expired
		c.mu.Unlock()
		if expired {
			return 0, os.ErrDeadlineExceeded
		}
		select {
		case reply := <-c.replies:
			return copy(p, reply), nil
		case <-c.wake:
		}
	}
}

func (c *scriptedConn) SetReadDeadline(t time.Time) error {
	if c.deadlineErr != nil {
		return c.deadlineErr
	}
	c.mu.Lock()
	c.expired = !t.IsZero() && !t.After(time.Now())
	c.mu.Unlock()
	c.wake <- struct{}{}
	return nil
}

func (c *scriptedConn) Close() error { return nil }

func measureWith(ctx context.Context, conn *scriptedConn) ([]gameSample, error) {
	tunnel := &udpTunnel{conn: conn}
	return tunnel.measure(ctx, "stun.example:3478")
}

func TestMeasureSeparatesSendFailuresFromLoss(t *testing.T) {
	fastGameTimings(t)
	failEvery := func(k int, short bool) func(int) (bool, error) {
		return func(n int) (bool, error) {
			if n%k != 0 {
				return false, nil
			}
			if short {
				return true, nil
			}
			return false, syscall.ENOBUFS
		}
	}
	cases := []struct {
		name     string
		setup    func(c *scriptedConn)
		sent     int
		received int
		fails    bool
	}{
		{"all sent and answered", func(c *scriptedConn) { c.answer = stunMessage }, 40, 40, false},
		{"sent without answer", func(c *scriptedConn) {}, 40, 0, false},
		{"invalid answers", func(c *scriptedConn) { c.answer = func(r []byte) []byte { return r } }, 40, 0, false},
		{"few send errors are excluded", func(c *scriptedConn) { c.answer = stunMessage; c.write = failEvery(10, false) }, 36, 36, false},
		{"few short writes are excluded", func(c *scriptedConn) { c.answer = stunMessage; c.write = failEvery(10, true) }, 36, 36, false},
		{"many send errors", func(c *scriptedConn) { c.write = failEvery(2, false) }, 0, 0, true},
		{"all short writes", func(c *scriptedConn) { c.write = failEvery(1, true) }, 0, 0, true},
		{"deadline error", func(c *scriptedConn) { c.deadlineErr = errors.New("deadline") }, 0, 0, true},
		{"receive error", func(c *scriptedConn) { c.readErr = syscall.ECONNREFUSED }, 0, 0, true},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			conn := newScriptedConn()
			c.setup(conn)
			samples, err := measureWith(context.Background(), conn)
			if (err != nil) != c.fails {
				t.Fatalf("error = %v", err)
			}
			if len(samples) != c.sent || receivedCount(samples) != c.received {
				t.Fatalf("sent %d received %d, want %d %d", len(samples), receivedCount(samples), c.sent, c.received)
			}
		})
	}
}

func TestMeasureDetectsLostControlConnection(t *testing.T) {
	fastGameTimings(t)
	lost := make(chan struct{})
	close(lost)
	conn := newScriptedConn()
	conn.answer = stunMessage
	tunnel := &udpTunnel{conn: conn, lost: lost}
	if _, err := tunnel.measure(context.Background(), "stun.example:3478"); err == nil {
		t.Fatal("lost control connection must invalidate the measurement")
	}
}

func TestMeasureCancel(t *testing.T) {
	for name, after := range map[string]time.Duration{"while sending": 200 * time.Millisecond, "while waiting": gameSamples*gameInterval + 200*time.Millisecond} {
		ctx, cancel := context.WithTimeout(context.Background(), after)
		start := time.Now()
		_, err := measureWith(ctx, newScriptedConn())
		cancel()
		if !errors.Is(err, context.DeadlineExceeded) || time.Since(start) > after+500*time.Millisecond {
			t.Fatalf("%s: err %v after %v", name, err, time.Since(start))
		}
	}
}

func TestSecondStunDestination(t *testing.T) {
	fastGameTimings(t)
	const first, second = "stun.cloudflare.com", "stun.l.google.com"
	cases := []struct {
		name        string
		action      func(host string, seq int) string
		status      UDPStatus
		received    int
		destination string
		secondUsed  bool
	}{
		{"first healthy", func(string, int) string { return "reply" }, UDPWorking, 40, first, false},
		{"first unreachable", func(h string, _ int) string {
			if h == first {
				return "drop"
			}
			return "reply"
		}, UDPWorking, 40, second, false},
		{"first lossy second healthy", func(h string, s int) string {
			if h == first && s > 0 && s%3 == 0 {
				return "drop"
			}
			return "reply"
		}, UDPWorking, 40, second, true},
		{"both lossy keeps the better one", func(h string, s int) string {
			if s > 0 && (h == first && s%2 == 0 || h == second && s%4 == 0) {
				return "drop"
			}
			return "reply"
		}, UDPDegraded, 30, second, true},
		{"second invalid", func(h string, s int) string {
			if h == second {
				return "short"
			}
			if s > 0 && s%3 == 0 {
				return "drop"
			}
			return "reply"
		}, UDPDegraded, 27, first, false},
		{"both unreachable", func(string, int) string { return "drop" }, UDPUnknown, 0, "", false},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			var mu sync.Mutex
			hosts := map[string]int{}
			info := fakeSocks{stun: func(h string, s int) string {
				mu.Lock()
				hosts[h]++
				mu.Unlock()
				return c.action(h, s)
			}}.start(t)
			outcome, err := udpGameSamples(context.Background(), info)
			if err != nil {
				t.Fatal(err)
			}
			if outcome.status != c.status || receivedCount(outcome.samples) != c.received || len(outcome.samples) > gameSamples {
				t.Fatalf("status %v received %d of %d: %s", outcome.status, receivedCount(outcome.samples), len(outcome.samples), outcome.note)
			}
			if c.destination != "" && !strings.Contains(outcome.note, "destination "+c.destination) {
				t.Fatalf("note %q, want destination %s", outcome.note, c.destination)
			}
			mu.Lock()
			defer mu.Unlock()
			if c.name == "first healthy" && hosts[second] > 2 {
				t.Fatalf("second destination was measured needlessly: %d packets", hosts[second])
			}
			if c.secondUsed && hosts[second] <= gameSamples {
				t.Fatalf("second destination was not measured: %d packets", hosts[second])
			}
		})
	}
}

func TestMissLabelFollowsMethod(t *testing.T) {
	for method, want := range map[GameMethod]string{GameMethodUDP: "Packet loss", GameMethodTunnel: "Failure rate", GameMethodTCP: "Failure rate"} {
		if got := (GameResult{Method: method}).MissLabel(); got != want {
			t.Fatalf("%s: %s", method, got)
		}
	}
}