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
	"strconv"
	"sync"
	"time"
)

const (
	gameURL              = "https://www.gstatic.com/generate_204"
	stunMagicCookie      = 0x2112A442
	stunRequestType      = 0x0001
	stunResponseType     = 0x0101
	stunHeaderSize       = 20
	stunMappedAddress    = 0x0001
	stunXorMappedAddress = 0x0020
	gameWarmupRounds     = 2
)

var (
	gameUDPTimeout    = 2 * time.Second
	gameWarmupTimeout = 3 * time.Second
	gameStunServers   = []string{"stun.cloudflare.com:3478", "stun.l.google.com:19302"}
	gameXrayBinary    = "./xray/xray"
)

const socksCommandNotSupported = 0x07

var socksReplyMeanings = map[byte]string{
	0x01: "general SOCKS server failure",
	0x02: "not allowed by ruleset",
	0x03: "network unreachable",
	0x04: "host unreachable",
	0x05: "connection refused",
	0x06: "TTL expired",
	0x07: "command not supported",
	0x08: "address type not supported",
}

type socksReplyError struct {
	code byte
}

func (e socksReplyError) Error() string {
	meaning, known := socksReplyMeanings[e.code]
	if !known {
		meaning = "unknown reply code"
	}
	return fmt.Sprintf("SOCKS reply 0x%02x: %s", e.code, meaning)
}

type socksHandshakeError struct {
	err error
}

func (e socksHandshakeError) Error() string {
	return "SOCKS handshake: " + e.err.Error()
}

func (e socksHandshakeError) Unwrap() error {
	return e.err
}

type datagramConn interface {
	Read([]byte) (int, error)
	Write([]byte) (int, error)
	SetReadDeadline(time.Time) error
	Close() error
}

type udpTunnel struct {
	control net.Conn
	conn    datagramConn
	lost    <-chan struct{}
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
		if length[0] == 0 {
			return "", 0, errors.New("empty domain name")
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
		if reply[0] != 1 || reply[1] != 0 {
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
	if head[0] != 5 {
		return "", 0, fmt.Errorf("invalid SOCKS version %d in reply", head[0])
	}
	if head[2] != 0 {
		return "", 0, fmt.Errorf("invalid reserved byte %d in SOCKS reply", head[2])
	}
	if head[1] != 0 {
		return "", 0, socksReplyError{code: head[1]}
	}
	host, port, err := readSocksAddress(control, head[3])
	if err != nil {
		return "", 0, fmt.Errorf("incomplete or invalid SOCKS reply: %w", err)
	}
	if port == 0 {
		return "", 0, errors.New("invalid port 0 in SOCKS reply")
	}
	return host, port, nil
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
	if err := control.SetDeadline(time.Now().Add(gameWarmupTimeout)); err != nil {
		control.Close()
		return nil, err
	}
	host, port, err := socksHandshake(control, info)
	if err != nil {
		control.Close()
		return nil, socksHandshakeError{err: err}
	}
	if err := control.SetDeadline(time.Time{}); err != nil {
		control.Close()
		return nil, err
	}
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
	lost := make(chan struct{})
	go func() {
		io.Copy(io.Discard, control)
		close(lost)
	}()
	return &udpTunnel{control: control, conn: conn, lost: lost}, nil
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

func parseSocksDatagram(datagram []byte) ([]byte, bool) {
	if len(datagram) < 4 || datagram[0] != 0 || datagram[1] != 0 || datagram[2] != 0 {
		return nil, false
	}
	r := bytes.NewReader(datagram[4:])
	_, port, err := readSocksAddress(r, datagram[3])
	if err != nil || port == 0 {
		return nil, false
	}
	return datagram[len(datagram)-r.Len():], true
}

func validStunAddress(value []byte) bool {
	if len(value) < 4 || value[0] != 0 {
		return false
	}
	return value[1] == 1 && len(value) == 8 || value[1] == 2 && len(value) == 20
}

func validStunAttributes(attributes []byte) bool {
	mapped := false
	for len(attributes) > 0 {
		if len(attributes) < 4 {
			return false
		}
		kind := binary.BigEndian.Uint16(attributes)
		length := int(binary.BigEndian.Uint16(attributes[2:]))
		padded := (length + 3) &^ 3
		if padded > len(attributes)-4 {
			return false
		}
		if kind == stunMappedAddress || kind == stunXorMappedAddress {
			if !validStunAddress(attributes[4 : 4+length]) {
				return false
			}
			mapped = true
		}
		attributes = attributes[4+padded:]
	}
	return mapped
}

func parseStunReply(datagram []byte) ([12]byte, bool) {
	var id [12]byte
	message, ok := parseSocksDatagram(datagram)
	if !ok || len(message) < stunHeaderSize ||
		binary.BigEndian.Uint16(message) != stunResponseType ||
		int(binary.BigEndian.Uint16(message[2:])) != len(message)-stunHeaderSize ||
		binary.BigEndian.Uint32(message[4:]) != stunMagicCookie ||
		!validStunAttributes(message[stunHeaderSize:]) {
		return id, false
	}
	copy(id[:], message[8:stunHeaderSize])
	return id, true
}

func isTimeout(err error) bool {
	var netErr net.Error
	return errors.As(err, &netErr) && netErr.Timeout()
}

func (t *udpTunnel) send(packet []byte) error {
	n, err := t.conn.Write(packet)
	if err != nil {
		return err
	}
	if n != len(packet) {
		return io.ErrShortWrite
	}
	return nil
}

func (t *udpTunnel) warmUp(ctx context.Context, servers []string) (int, error) {
	stop := context.AfterFunc(ctx, func() { t.conn.SetReadDeadline(time.Now()) })
	defer stop()
	buffer := make([]byte, 2048)
	sent := make(map[[12]byte]int)
	var sendError, receiveError error
	for round := 0; round < gameWarmupRounds && ctx.Err() == nil; round++ {
		for index, server := range servers {
			packet, id, err := buildStunDatagram(server)
			if err != nil {
				return -1, err
			}
			if err := t.send(packet); err != nil {
				sendError = err
				continue
			}
			sent[id] = index
		}
		deadline := time.Now().Add(gameWarmupTimeout)
		if err := t.conn.SetReadDeadline(deadline); err != nil {
			return -1, fmt.Errorf("set UDP deadline: %w", err)
		}
		for ctx.Err() == nil && time.Now().Before(deadline) {
			n, err := t.conn.Read(buffer)
			if err != nil {
				if isTimeout(err) || errors.Is(err, net.ErrClosed) {
					break
				}
				receiveError = err
				pause(ctx, 50*time.Millisecond)
				continue
			}
			if id, ok := parseStunReply(buffer[:n]); ok {
				if index, known := sent[id]; known {
					return index, nil
				}
			}
		}
	}
	if err := ctx.Err(); err != nil {
		return -1, err
	}
	if len(sent) == 0 && sendError != nil {
		return -1, fmt.Errorf("send UDP packet: %w", sendError)
	}
	if receiveError != nil {
		return -1, fmt.Errorf("receive UDP packet: %w", receiveError)
	}
	return -1, nil
}

func (t *udpTunnel) measure(ctx context.Context, server string) ([]gameSample, error) {
	var mu sync.Mutex
	samples := make([]gameSample, 0, gameSamples)
	sentAt := make([]time.Time, 0, gameSamples)
	pending := make(map[[12]byte]int, gameSamples)
	var receiveError error
	var sendError error

	if err := t.conn.SetReadDeadline(time.Time{}); err != nil {
		return nil, fmt.Errorf("set UDP deadline: %w", err)
	}
	progress := make(chan struct{}, 1)
	done := make(chan struct{})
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
				mu.Lock()
				receiveError = err
				mu.Unlock()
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
			}
			mu.Unlock()
			select {
			case progress <- struct{}{}:
			default:
			}
		}
	}()

	var fatal error
	ticker := time.NewTicker(gameInterval)
	defer ticker.Stop()
	for i := 0; i < gameSamples && ctx.Err() == nil; i++ {
		packet, id, err := buildStunDatagram(server)
		if err != nil {
			fatal = err
			break
		}
		mu.Lock()
		now := time.Now()
		if err := t.send(packet); err != nil {
			sendError = err
		} else {
			pending[id] = len(samples)
			samples = append(samples, gameSample{})
			sentAt = append(sentAt, now)
		}
		mu.Unlock()
		select {
		case <-ctx.Done():
		case <-ticker.C:
		}
	}

	wait := time.NewTimer(gameUDPTimeout)
	defer wait.Stop()
	for waiting := fatal == nil; waiting && ctx.Err() == nil; {
		mu.Lock()
		waiting = len(pending) > 0
		mu.Unlock()
		if !waiting {
			break
		}
		select {
		case <-progress:
		case <-ctx.Done():
		case <-wait.C:
			waiting = false
		}
	}
	close(quit)
	if err := t.conn.SetReadDeadline(time.Now()); err != nil {
		t.conn.Close()
		fatal = fmt.Errorf("set UDP deadline: %w", err)
	}
	<-done

	if err := ctx.Err(); err != nil {
		return nil, err
	}
	select {
	case <-t.lost:
		return nil, errors.New("SOCKS control connection closed during the test")
	default:
	}
	switch {
	case fatal != nil:
		return nil, fatal
	case receiveError != nil:
		return nil, fmt.Errorf("receive UDP packet: %w", receiveError)
	case len(samples) < gameMinSent:
		return nil, fmt.Errorf("only %d of %d UDP packets could be sent: %v", len(samples), gameSamples, sendError)
	}
	return samples, nil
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

type udpOutcome struct {
	samples []gameSample
	status  UDPStatus
	note    string
}

type destinationResult struct {
	server  string
	samples []gameSample
}

func (d destinationResult) analysis() GameResult {
	return analyzeGameSamples(PingResult{}, gameMeasurement{samples: d.samples, method: GameMethodUDP})
}

func (d destinationResult) acceptable() bool {
	return classifyUDP(d.samples) != UDPUnknown && d.analysis().Eligible()
}

func (d destinationResult) betterThan(other destinationResult) bool {
	mine, theirs := classifyUDP(d.samples) != UDPUnknown, classifyUDP(other.samples) != UDPUnknown
	if mine != theirs {
		return mine
	}
	a, b := d.analysis(), other.analysis()
	if a.Score != b.Score {
		return a.Score > b.Score
	}
	return a.Received > b.Received
}

func (d destinationResult) summary() string {
	return fmt.Sprintf("%s: %d of %d replies", d.server, receivedCount(d.samples), len(d.samples))
}

func testDestinations(ctx context.Context, info *xraySocksInfo, servers []string) (destinationResult, int, error) {
	var none destinationResult
	tunnel, err := openUDPTunnel(ctx, info)
	if err != nil {
		return none, -1, err
	}
	defer tunnel.close()
	index, err := tunnel.warmUp(ctx, servers)
	if err != nil || index < 0 {
		return none, -1, err
	}
	samples, err := tunnel.measure(ctx, servers[index])
	if err != nil {
		return none, -1, err
	}
	return destinationResult{server: servers[index], samples: samples}, index, nil
}

func udpGameSamples(ctx context.Context, info *xraySocksInfo) (udpOutcome, error) {
	servers := append([]string(nil), gameStunServers...)
	first, index, err := testDestinations(ctx, info, servers)
	if ctxErr := ctx.Err(); ctxErr != nil {
		return udpOutcome{}, ctxErr
	}
	if err != nil {
		var reply socksReplyError
		if errors.As(err, &reply) && reply.code == socksCommandNotSupported {
			return udpOutcome{status: UDPUnsupported, note: err.Error()}, nil
		}
		var handshake socksHandshakeError
		if errors.As(err, &handshake) {
			return udpOutcome{status: UDPUnknown, note: err.Error()}, nil
		}
		return udpOutcome{}, err
	}
	if index < 0 {
		return udpOutcome{status: UDPUnknown, note: "no valid STUN reply from any test server"}, nil
	}

	best := first
	note := "destination " + first.server
	if !first.acceptable() {
		rest := append(append([]string(nil), servers[:index]...), servers[index+1:]...)
		if len(rest) > 0 {
			second, secondIndex, secondErr := testDestinations(ctx, info, rest)
			if ctxErr := ctx.Err(); ctxErr != nil {
				return udpOutcome{}, ctxErr
			}
			switch {
			case secondErr != nil:
				note += "; second destination failed: " + secondErr.Error()
			case secondIndex < 0:
				note += "; second destination gave no reply"
			default:
				other := second
				if second.betterThan(first) {
					best, other = second, first
				}
				note = "destination " + best.server + "; also tested " + other.summary()
			}
		}
	}
	if unsent := gameSamples - len(best.samples); unsent > 0 {
		note += fmt.Sprintf("; %d packets not sent (excluded)", unsent)
	}
	status := classifyUDP(best.samples)
	if status == UDPUnknown {
		note = "too few STUN replies; " + note
	}
	return udpOutcome{samples: best.samples, status: status, note: note}, nil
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
	udp, err := udpGameSamples(ctx, info)
	if err != nil {
		return gameMeasurement{}, err
	}
	if udp.status == UDPWorking || udp.status == UDPDegraded {
		return gameMeasurement{samples: udp.samples, method: GameMethodUDP, udp: udp.status, note: udp.note}, nil
	}
	samples, err := tunnelGameSamples(ctx, info)
	return gameMeasurement{samples: samples, method: GameMethodTunnel, udp: udp.status, note: udp.note}, err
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
	defer removeXrayTempConfig(configPath)
	if err := enableUDPInbound(configPath); err != nil {
		return none, fmt.Errorf("build config: %w", err)
	}
	core, err := startXrayProcess(gameXrayBinary, configPath, io.Discard, io.Discard)
	if err != nil {
		return none, fmt.Errorf("start core: %w", err)
	}
	defer func() {
		core.stop()
		time.Sleep(xrayKillSleep)
	}()
	if err := waitForGameCore(ctx, socksPort, core.exited); err != nil {
		return none, err
	}
	measurement, err := measureThroughSocks(ctx, socksInfo)
	if err != nil {
		return none, err
	}
	select {
	case <-core.exited:
		return none, errors.New("Xray core exited during the test")
	default:
	}
	return measurement, nil
}