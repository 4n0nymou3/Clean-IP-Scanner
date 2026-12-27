package scanner

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"os/exec"
	"strconv"
	"sync"
	"syscall"
	"time"
)

const (
	gameURL          = "https://www.gstatic.com/generate_204"
	stunMagicCookie  = 0x2112A442
	stunRequestType  = 0x0001
	stunResponseType = 0x0101
	stunHeaderSize   = 20
	gameWarmupRounds = 2
)

var (
	gameUDPTimeout    = 2 * time.Second
	gameWarmupTimeout = 3 * time.Second
	gameStunServers   = []string{"stun.cloudflare.com:3478", "stun.l.google.com:19302"}
	gameXrayBinary    = "./xray/xray"
)

type socksRefusedError struct {
	code byte
}

func (e socksRefusedError) Error() string {
	return fmt.Sprintf("socks UDP associate refused with code %d", e.code)
}

type udpTunnel struct {
	control net.Conn
	conn    *net.UDPConn
}

func (t *udpTunnel) close() {
	t.conn.Close()
	t.control.Close()
}

func readSocksAddress(r io.Reader, addrType byte) (string, int, error) {
	var host string
	switch addrType {
	case 1, 4:
		size := net.IPv4len
		if addrType == 4 {
			size = net.IPv6len
		}
		raw := make([]byte, size)
		if _, err := io.ReadFull(r, raw); err != nil {
			return "", 0, err
		}
		host = net.IP(raw).String()
	case 3:
		length := make([]byte, 1)
		if _, err := io.ReadFull(r, length); err != nil {
			return "", 0, err
		}
		raw := make([]byte, int(length[0]))
		if _, err := io.ReadFull(r, raw); err != nil {
			return "", 0, err
		}
		host = string(raw)
	default:
		return "", 0, fmt.Errorf("unknown address type %d", addrType)
	}
	port := make([]byte, 2)
	if _, err := io.ReadFull(r, port); err != nil {
		return "", 0, err
	}
	return host, int(binary.BigEndian.Uint16(port)), nil
}

func socksHandshake(control net.Conn, info *xraySocksInfo) (string, int, error) {
	method := byte(0)
	if info.User != "" && info.Pass != "" {
		method = 2
	}
	if _, err := control.Write([]byte{5, 1, method}); err != nil {
		return "", 0, err
	}
	reply := make([]byte, 2)
	if _, err := io.ReadFull(control, reply); err != nil {
		return "", 0, err
	}
	if reply[0] != 5 || reply[1] != method {
		return "", 0, errors.New("socks method rejected")
	}
	if method == 2 {
		auth := []byte{1, byte(len(info.User))}
		auth = append(auth, info.User...)
		auth = append(auth, byte(len(info.Pass)))
		auth = append(auth, info.Pass...)
		if _, err := control.Write(auth); err != nil {
			return "", 0, err
		}
		if _, err := io.ReadFull(control, reply); err != nil {
			return "", 0, err
		}
		if reply[1] != 0 {
			return "", 0, errors.New("socks authentication failed")
		}
	}
	if _, err := control.Write([]byte{5, 3, 0, 1, 0, 0, 0, 0, 0, 0}); err != nil {
		return "", 0, err
	}
	head := make([]byte, 4)
	if _, err := io.ReadFull(control, head); err != nil {
		return "", 0, err
	}
	if head[1] != 0 {
		return "", 0, socksRefusedError{code: head[1]}
	}
	return readSocksAddress(control, head[3])
}

func openUDPTunnel(ctx context.Context, info *xraySocksInfo) (*udpTunnel, error) {
	server := net.JoinHostPort(info.Address, strconv.Itoa(info.Port))
	dialer := net.Dialer{Timeout: gameWarmupTimeout}
	control, err := dialer.DialContext(ctx, "tcp", server)
	if err != nil {
		return nil, err
	}
	stop := context.AfterFunc(ctx, func() { control.Close() })
	defer stop()
	control.SetDeadline(time.Now().Add(gameWarmupTimeout))
	host, port, err := socksHandshake(control, info)
	if err != nil {
		control.Close()
		return nil, err
	}
	control.SetDeadline(time.Time{})
	if ip := net.ParseIP(host); ip == nil || ip.IsUnspecified() {
		host = control.RemoteAddr().(*net.TCPAddr).IP.String()
	}
	relay, err := net.ResolveUDPAddr("udp", net.JoinHostPort(host, strconv.Itoa(port)))
	if err != nil {
		control.Close()
		return nil, err
	}
	conn, err := net.DialUDP("udp", nil, relay)
	if err != nil {
		control.Close()
		return nil, err
	}
	return &udpTunnel{control: control, conn: conn}, nil
}

func buildStunDatagram(server string) ([]byte, [12]byte, error) {
	var id [12]byte
	host, portText, err := net.SplitHostPort(server)
	if err != nil {
		return nil, id, err
	}
	port, err := strconv.Atoi(portText)
	if err != nil {
		return nil, id, err
	}
	if _, err := rand.Read(id[:]); err != nil {
		return nil, id, err
	}
	packet := []byte{0, 0, 0, 3, byte(len(host))}
	packet = append(packet, host...)
	packet = binary.BigEndian.AppendUint16(packet, uint16(port))
	packet = binary.BigEndian.AppendUint16(packet, stunRequestType)
	packet = binary.BigEndian.AppendUint16(packet, 0)
	packet = binary.BigEndian.AppendUint32(packet, stunMagicCookie)
	packet = append(packet, id[:]...)
	return packet, id, nil
}

func parseStunReply(datagram []byte) ([12]byte, bool) {
	var id [12]byte
	if len(datagram) < 4 || datagram[2] != 0 {
		return id, false
	}
	r := bytes.NewReader(datagram[4:])
	if _, _, err := readSocksAddress(r, datagram[3]); err != nil {
		return id, false
	}
	message := datagram[len(datagram)-r.Len():]
	if len(message) < stunHeaderSize ||
		binary.BigEndian.Uint16(message) != stunResponseType ||
		int(binary.BigEndian.Uint16(message[2:])) != len(message)-stunHeaderSize ||
		binary.BigEndian.Uint32(message[4:]) != stunMagicCookie {
		return id, false
	}
	copy(id[:], message[8:stunHeaderSize])
	return id, true
}

func isTimeout(err error) bool {
	var netErr net.Error
	return errors.As(err, &netErr) && netErr.Timeout()
}

func (t *udpTunnel) warmUp(ctx context.Context, servers []string) int {
	stop := context.AfterFunc(ctx, func() { t.conn.SetReadDeadline(time.Now()) })
	defer stop()
	buffer := make([]byte, 2048)
	sent := make(map[[12]byte]int)
	for round := 0; round < gameWarmupRounds; round++ {
		for index, server := range servers {
			packet, id, err := buildStunDatagram(server)
			if err != nil {
				continue
			}
			sent[id] = index
			t.conn.Write(packet)
		}
		deadline := time.Now().Add(gameWarmupTimeout)
		t.conn.SetReadDeadline(deadline)
		for ctx.Err() == nil && time.Now().Before(deadline) {
			n, err := t.conn.Read(buffer)
			if err != nil {
				if isTimeout(err) || errors.Is(err, net.ErrClosed) {
					break
				}
				pause(ctx, 50*time.Millisecond)
				continue
			}
			if id, ok := parseStunReply(buffer[:n]); ok {
				if index, known := sent[id]; known {
					return index
				}
			}
		}
		if ctx.Err() != nil {
			break
		}
	}
	return -1
}

func (t *udpTunnel) measure(ctx context.Context, server string) []gameSample {
	var mu sync.Mutex
	samples := make([]gameSample, 0, gameSamples)
	sentAt := make([]time.Time, 0, gameSamples)
	pending := make(map[[12]byte]int, gameSamples)
	answered := 0

	t.conn.SetReadDeadline(time.Time{})
	done := make(chan struct{})
	allAnswered := make(chan struct{})
	quit := make(chan struct{})
	go func() {
		defer close(done)
		buffer := make([]byte, 2048)
		for {
			n, err := t.conn.Read(buffer)
			if err != nil {
				if isTimeout(err) || errors.Is(err, net.ErrClosed) {
					return
				}
				select {
				case <-quit:
					return
				case <-time.After(10 * time.Millisecond):
					continue
				}
			}
			id, ok := parseStunReply(buffer[:n])
			if !ok {
				continue
			}
			mu.Lock()
			if index, found := pending[id]; found {
				delete(pending, id)
				if rtt := time.Since(sentAt[index]); rtt <= gameUDPTimeout {
					samples[index] = gameSample{rtt: rtt, ok: true}
				}
				answered++
				if answered == gameSamples {
					close(allAnswered)
				}
			}
			mu.Unlock()
		}
	}()

	ticker := time.NewTicker(gameInterval)
	defer ticker.Stop()
	for i := 0; i < gameSamples && ctx.Err() == nil; i++ {
		packet, id, err := buildStunDatagram(server)
		if err != nil {
			break
		}
		mu.Lock()
		pending[id] = len(samples)
		samples = append(samples, gameSample{})
		sentAt = append(sentAt, time.Now())
		mu.Unlock()
		t.conn.Write(packet)
		select {
		case <-ctx.Done():
		case <-ticker.C:
		}
	}

	wait := time.NewTimer(gameUDPTimeout)
	defer wait.Stop()
	select {
	case <-allAnswered:
	case <-ctx.Done():
	case <-wait.C:
	}
	close(quit)
	t.conn.SetReadDeadline(time.Now())
	<-done
	return samples
}

func receivedCount(samples []gameSample) int {
	count := 0
	for _, s := range samples {
		if s.ok {
			count++
		}
	}
	return count
}

func classifyUDP(samples []gameSample) UDPStatus {
	received := receivedCount(samples)
	if received < gameUDPMinReplies {
		return UDPUnknown
	}
	if float64(len(samples)-received)/float64(len(samples)) <= gameUDPMaxCleanLoss {
		return UDPWorking
	}
	return UDPDegraded
}

func udpGameSamples(ctx context.Context, info *xraySocksInfo) ([]gameSample, UDPStatus) {
	servers := append([]string(nil), gameStunServers...)
	var best []gameSample
	for len(servers) > 0 && ctx.Err() == nil {
		tunnel, err := openUDPTunnel(ctx, info)
		if err != nil {
			var refused socksRefusedError
			if errors.As(err, &refused) {
				return nil, UDPUnsupported
			}
			break
		}
		index := tunnel.warmUp(ctx, servers)
		if index < 0 {
			tunnel.close()
			break
		}
		samples := tunnel.measure(ctx, servers[index])
		tunnel.close()
		if receivedCount(samples) > receivedCount(best) {
			best = samples
		}
		if receivedCount(best) >= gameUDPMinReplies {
			break
		}
		servers = append(servers[:index], servers[index+1:]...)
	}
	return best, classifyUDP(best)
}

func tunnelGameSamples(ctx context.Context, info *xraySocksInfo) ([]gameSample, error) {
	client, err := makeTestHTTPClient(info, gameWarmupTimeout)
	if err != nil {
		return nil, err
	}
	transport, ok := client.Transport.(*http.Transport)
	if !ok {
		return nil, errors.New("unexpected HTTP transport")
	}
	transport.DisableKeepAlives = false
	defer transport.CloseIdleConnections()

	request := func() bool {
		req, err := http.NewRequestWithContext(ctx, http.MethodGet, gameURL, nil)
		if err != nil {
			return false
		}
		resp, err := client.Do(req)
		if err != nil {
			return false
		}
		io.Copy(io.Discard, resp.Body)
		resp.Body.Close()
		return resp.StatusCode == 200 || resp.StatusCode == 204
	}
	if !request() {
		return nil, ctx.Err()
	}
	client.Timeout = gameUDPTimeout
	return sequentialSamples(ctx, request)
}

func enableUDPInbound(path string) error {
	data, err := os.ReadFile(path)
	if err != nil {
		return err
	}
	var cfg map[string]interface{}
	if err := json.Unmarshal(data, &cfg); err != nil {
		return err
	}
	inbounds, ok := cfg["inbounds"].([]interface{})
	if !ok || len(inbounds) == 0 {
		return errors.New("no inbound in generated config")
	}
	inbound, ok := inbounds[0].(map[string]interface{})
	if !ok {
		return errors.New("invalid inbound in generated config")
	}
	settings, ok := inbound["settings"].(map[string]interface{})
	if !ok {
		settings = map[string]interface{}{"auth": "noauth"}
		inbound["settings"] = settings
	}
	settings["udp"] = true
	settings["ip"] = "127.0.0.1"
	updated, err := json.MarshalIndent(cfg, "", "  ")
	if err != nil {
		return err
	}
	return os.WriteFile(path, updated, 0600)
}

func waitForGameCore(ctx context.Context, port int, exited <-chan struct{}) error {
	address := net.JoinHostPort("127.0.0.1", strconv.Itoa(port))
	dialer := net.Dialer{Timeout: 100 * time.Millisecond}
	deadline := time.Now().Add(xraySocksReadyTimeout)
	for time.Now().Before(deadline) {
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-exited:
			return errors.New("Xray core exited before it was ready")
		default:
		}
		conn, err := dialer.DialContext(ctx, "tcp", address)
		if err == nil {
			conn.Close()
			return nil
		}
		pause(ctx, 50*time.Millisecond)
	}
	return fmt.Errorf("Xray core not ready after %v", xraySocksReadyTimeout)
}

func measureThroughSocks(ctx context.Context, info *xraySocksInfo) (gameMeasurement, error) {
	samples, status := udpGameSamples(ctx, info)
	if err := ctx.Err(); err != nil {
		return gameMeasurement{}, err
	}
	if status == UDPWorking || status == UDPDegraded {
		return gameMeasurement{samples: samples, method: GameMethodUDP, udp: status}, nil
	}
	samples, err := tunnelGameSamples(ctx, info)
	return gameMeasurement{samples: samples, method: GameMethodTunnel, udp: status}, err
}

func xrayGameProbe(ctx context.Context, pr PingResult) (gameMeasurement, error) {
	var none gameMeasurement
	socksPort, err := findFreePort()
	if err != nil {
		return none, err
	}
	configPath, socksInfo, err := createTempConfigWithIP(pr.IP.String(), socksPort, pr.Port)
	if err != nil {
		return none, fmt.Errorf("build config: %w", err)
	}
	defer os.Remove(configPath)
	if err := enableUDPInbound(configPath); err != nil {
		return none, fmt.Errorf("build config: %w", err)
	}
	cmd := exec.Command(gameXrayBinary, "run", "-c", configPath)
	cmd.SysProcAttr = &syscall.SysProcAttr{Setpgid: true}
	cmd.Stdout = io.Discard
	cmd.Stderr = io.Discard
	if err := cmd.Start(); err != nil {
		return none, fmt.Errorf("start core: %w", err)
	}
	exited := make(chan struct{})
	go func() {
		cmd.Wait()
		close(exited)
	}()
	defer func() {
		syscall.Kill(-cmd.Process.Pid, syscall.SIGKILL)
		<-exited
		time.Sleep(xrayKillSleep)
	}()
	if err := waitForGameCore(ctx, socksPort, exited); err != nil {
		return none, err
	}
	measurement, err := measureThroughSocks(ctx, socksInfo)
	if err != nil {
		return none, err
	}
	select {
	case <-exited:
		return none, errors.New("Xray core exited during the test")
	default:
	}
	return measurement, nil
}