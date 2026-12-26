package scanner

import (
	"bytes"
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
	gameWarmupTries  = 2
)

var (
	gameUDPTimeout    = 2 * time.Second
	gameWarmupTimeout = 3 * time.Second
	gameStunServers   = []string{"stun.cloudflare.com:3478", "stun.l.google.com:19302"}
)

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
		return "", 0, fmt.Errorf("socks UDP associate failed with code %d", head[1])
	}
	return readSocksAddress(control, head[3])
}

func openUDPTunnel(info *xraySocksInfo) (*udpTunnel, error) {
	server := net.JoinHostPort(info.Address, strconv.Itoa(info.Port))
	control, err := net.DialTimeout("tcp", server, gameWarmupTimeout)
	if err != nil {
		return nil, err
	}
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
		binary.BigEndian.Uint32(message[4:]) != stunMagicCookie {
		return id, false
	}
	copy(id[:], message[8:stunHeaderSize])
	return id, true
}

func (t *udpTunnel) warmUp(stopCh <-chan struct{}, server string) bool {
	buffer := make([]byte, 2048)
	for i := 0; i < gameWarmupTries; i++ {
		if stopRequested(stopCh) {
			return false
		}
		packet, id, err := buildStunDatagram(server)
		if err != nil {
			return false
		}
		if _, err := t.conn.Write(packet); err != nil {
			return false
		}
		t.conn.SetReadDeadline(time.Now().Add(gameWarmupTimeout))
		for {
			n, err := t.conn.Read(buffer)
			if err != nil {
				break
			}
			if got, ok := parseStunReply(buffer[:n]); ok && got == id {
				return true
			}
		}
	}
	return false
}

func (t *udpTunnel) measure(stopCh <-chan struct{}, server string) []gameSample {
	var mu sync.Mutex
	samples := make([]gameSample, 0, gameSamples)
	sentAt := make([]time.Time, 0, gameSamples)
	pending := make(map[[12]byte]int, gameSamples)
	answered := 0

	t.conn.SetReadDeadline(time.Time{})
	done := make(chan struct{})
	allAnswered := make(chan struct{})
	go func() {
		defer close(done)
		buffer := make([]byte, 2048)
		for {
			n, err := t.conn.Read(buffer)
			if err != nil {
				return
			}
			id, ok := parseStunReply(buffer[:n])
			if !ok {
				continue
			}
			mu.Lock()
			if index, found := pending[id]; found {
				delete(pending, id)
				rtt := time.Since(sentAt[index])
				if rtt <= gameUDPTimeout {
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
	for i := 0; i < gameSamples; i++ {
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
		case <-stopCh:
			i = gameSamples
		case <-ticker.C:
		}
	}

	select {
	case <-allAnswered:
	case <-stopCh:
	case <-time.After(gameUDPTimeout):
	}
	t.conn.SetReadDeadline(time.Now())
	<-done
	return samples
}

func udpGameSamples(stopCh <-chan struct{}, info *xraySocksInfo) []gameSample {
	for _, server := range gameStunServers {
		tunnel, err := openUDPTunnel(info)
		if err != nil {
			return nil
		}
		if !tunnel.warmUp(stopCh, server) {
			tunnel.close()
			continue
		}
		samples := tunnel.measure(stopCh, server)
		tunnel.close()
		return samples
	}
	return nil
}

func tunnelGameSamples(stopCh <-chan struct{}, info *xraySocksInfo) []gameSample {
	client, err := makeTestHTTPClient(info, gameWarmupTimeout)
	if err != nil {
		return nil
	}
	transport, ok := client.Transport.(*http.Transport)
	if !ok {
		return nil
	}
	transport.DisableKeepAlives = false
	defer transport.CloseIdleConnections()

	request := func() bool {
		resp, err := client.Get(gameURL)
		if err != nil {
			return false
		}
		io.Copy(io.Discard, resp.Body)
		resp.Body.Close()
		return resp.StatusCode == 200 || resp.StatusCode == 204
	}
	if !request() {
		return nil
	}
	client.Timeout = gameUDPTimeout

	samples := make([]gameSample, 0, gameSamples)
	for i := 0; i < gameSamples; i++ {
		if stopRequested(stopCh) {
			break
		}
		start := time.Now()
		success := request()
		samples = append(samples, gameSample{rtt: time.Since(start), ok: success})
		if wait := gameInterval - time.Since(start); wait > 0 {
			time.Sleep(wait)
		}
	}
	return samples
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

func xrayGameProbe(stopCh <-chan struct{}, pr PingResult) ([]gameSample, bool) {
	socksPort, err := findFreePort()
	if err != nil {
		return nil, false
	}
	configPath, socksInfo, err := createTempConfigWithIP(pr.IP.String(), socksPort, pr.Port)
	if err != nil {
		return nil, false
	}
	defer os.Remove(configPath)
	if err := enableUDPInbound(configPath); err != nil {
		return nil, false
	}
	cmd := exec.Command("./xray/xray", "run", "-c", configPath)
	cmd.SysProcAttr = &syscall.SysProcAttr{Setpgid: true}
	cmd.Stdout = io.Discard
	cmd.Stderr = io.Discard
	if err := cmd.Start(); err != nil {
		return nil, false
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
	if _, err := waitForSocksOrExit(socksPort, xraySocksReadyTimeout, exited); err != nil {
		return nil, false
	}

	udpSamples := udpGameSamples(stopCh, socksInfo)
	for _, s := range udpSamples {
		if s.ok {
			return udpSamples, true
		}
	}
	return tunnelGameSamples(stopCh, socksInfo), false
}