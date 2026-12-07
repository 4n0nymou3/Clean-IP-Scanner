package scanner

import (
	"bytes"
	"context"
	"crypto/tls"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"os/exec"
	"sort"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"

	"github.com/fatih/color"
	"golang.org/x/net/proxy"
)

const (
	xrayTestNum           = 10
	xrayPort              = 443
	xraySocksReadyTimeout = 8 * time.Second
	xrayPingTimes         = 1
	xrayPingTimeout       = 10 * time.Second
	xrayURLConfigPath     = "./config/xray_config.txt"
	xrayJSONConfigPath    = "./config/xray_config.json"
	xrayKillSleep         = 200 * time.Millisecond
)

var xrayTLSPorts = map[int]bool{
	443:  true,
	2053: true,
	2083: true,
	2087: true,
	2096: true,
	8443: true,
}

var xrayNonTLSPorts = map[int]bool{
	80:   true,
	8080: true,
	8880: true,
	2052: true,
	2082: true,
	2086: true,
	2095: true,
}

func adjustSecurityForPort(security string, p int, override int) string {
	if override == 0 {
		return security
	}
	normalized := strings.ToLower(strings.TrimSpace(security))
	if normalized != "" && normalized != "tls" && normalized != "none" {
		return security
	}
	if xrayTLSPorts[p] {
		return "tls"
	}
	if xrayNonTLSPorts[p] {
		return "none"
	}
	return security
}

func adjustStreamSettingsSecurity(ss map[string]interface{}, protocol string, p int) map[string]interface{} {
	if ss == nil {
		return ss
	}
	lowerProtocol := strings.ToLower(protocol)
	if lowerProtocol != "vless" && lowerProtocol != "vmess" && lowerProtocol != "trojan" {
		return ss
	}
	currentSecurity, _ := ss["security"].(string)
	newSecurity := adjustSecurityForPort(currentSecurity, p, p)
	if strings.ToLower(newSecurity) == strings.ToLower(currentSecurity) {
		return ss
	}
	if strings.ToLower(newSecurity) == "none" {
		delete(ss, "tlsSettings")
		delete(ss, "realitySettings")
		ss["security"] = "none"
	} else if strings.ToLower(newSecurity) == "tls" {
		if _, ok := ss["tlsSettings"].(map[string]interface{}); !ok {
			tlsSettings := map[string]interface{}{}
			if h := transportHost(ss); h != "" {
				tlsSettings["serverName"] = h
			}
			ss["tlsSettings"] = tlsSettings
		}
		delete(ss, "realitySettings")
		ss["security"] = "tls"
	}
	return ss
}

type xraySocksInfo struct {
	Address string
	Port    int
	User    string
	Pass    string
}

type xrayFailReason struct {
	ip     string
	reason string
}

var xrayDiagMu sync.Mutex
var xrayDiagStartupTimeout int
var xrayDiagHTTPError int
var xrayDiagWrongStatus int
var xrayDiagConfigError int
var xrayDiagFirstStderrSet bool
var xrayDiagFirstStderr string
var xrayFirstFailures []xrayFailReason

var allowedStreamFields = map[string]bool{
	"network": true, "security": true, "tlsSettings": true,
	"realitySettings": true, "wsSettings": true, "grpcSettings": true,
	"tcpSettings": true, "rawSettings": true, "httpSettings": true,
	"quicSettings": true, "dsSettings": true, "httpupgradeSettings": true,
	"splithttpSettings": true, "xhttpSettings": true, "kcpSettings": true,
	"hysteriaSettings": true, "masqueSettings": true, "xdriveSettings": true,
	"finalmask": true, "sockopt": true,
}

var urlPlaceholders = []string{
	"your-uuid", "your-server", "your-domain",
	"example.com", "ip_placeholder", "your-password", "your-id",
}

var jsonPlaceholders = []string{
	"your-uuid-here", "ip_placeholder", "your-domain.com",
}

func resetXrayDiag() {
	xrayDiagMu.Lock()
	xrayDiagStartupTimeout = 0
	xrayDiagHTTPError = 0
	xrayDiagWrongStatus = 0
	xrayDiagConfigError = 0
	xrayDiagFirstStderr = ""
	xrayDiagFirstStderrSet = false
	xrayFirstFailures = nil
	xrayDiagMu.Unlock()
}

func recordDiag(field string, ipStr string, detail string) {
	xrayDiagMu.Lock()
	switch field {
	case "startupTimeout":
		xrayDiagStartupTimeout++
	case "httpError":
		xrayDiagHTTPError++
	case "wrongStatus":
		xrayDiagWrongStatus++
	case "configError":
		xrayDiagConfigError++
	}
	if detail != "" && !xrayDiagFirstStderrSet {
		xrayDiagFirstStderr = detail
		xrayDiagFirstStderrSet = true
	}
	if ipStr != "" && len(xrayFirstFailures) < 3 {
		reason := field
		if detail != "" {
			reason = detail
		}
		xrayFirstFailures = append(xrayFirstFailures, xrayFailReason{ip: ipStr, reason: reason})
	}
	xrayDiagMu.Unlock()
}

func GetXrayDiagInfo() string {
	xrayDiagMu.Lock()
	defer xrayDiagMu.Unlock()
	total := xrayDiagStartupTimeout + xrayDiagHTTPError + xrayDiagWrongStatus + xrayDiagConfigError
	if total == 0 {
		return ""
	}
	const diagBoxWidth = 46
	diagBorder := strings.Repeat("=", diagBoxWidth)
	diagTitle := " Xray Diagnostic Report "
	diagPad := diagBoxWidth - len(diagTitle)
	diagLeft := diagPad / 2
	diagRight := diagPad - diagLeft
	diagTitledBorder := strings.Repeat("=", diagLeft) + diagTitle + strings.Repeat("=", diagRight)

	var sb strings.Builder
	sb.WriteString("\n" + diagTitledBorder + "\n")
	if xrayDiagStartupTimeout > 0 {
		sb.WriteString(fmt.Sprintf("  Core startup timeouts  : %d\n", xrayDiagStartupTimeout))
		sb.WriteString("    Core port did not bind in time. Device may be under load.\n")
	}
	if xrayDiagHTTPError > 0 {
		sb.WriteString(fmt.Sprintf("  Tunnel connection errors: %d\n", xrayDiagHTTPError))
		sb.WriteString("    Core started but tunnel could not reach the remote server.\n")
		sb.WriteString("    This is normal if those IPs are filtered on your network.\n")
	}
	if xrayDiagWrongStatus > 0 {
		sb.WriteString(fmt.Sprintf("  Unexpected HTTP status  : %d\n", xrayDiagWrongStatus))
	}
	if xrayDiagConfigError > 0 {
		sb.WriteString(fmt.Sprintf("  Config build errors     : %d\n", xrayDiagConfigError))
	}
	if len(xrayFirstFailures) > 0 {
		sb.WriteString("\n  First few failures:\n")
		for _, f := range xrayFirstFailures {
			sb.WriteString(fmt.Sprintf("    %-20s %s\n", f.ip, f.reason))
		}
	}
	if xrayDiagStartupTimeout > 0 {
		sb.WriteString("\n  NOTE: Core startup timeouts may indicate the device is too slow.\n")
		sb.WriteString("  Try closing background apps and running again.\n")
	}
	sb.WriteString(diagBorder + "\n")
	return sb.String()
}

func findFreePort() (int, error) {
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		return 0, fmt.Errorf("failed to find free port: %v", err)
	}
	p := l.Addr().(*net.TCPAddr).Port
	l.Close()
	return p, nil
}

func waitForSocksReady(p int, timeout time.Duration) error {
	deadline := time.Now().Add(timeout)
	for time.Now().Before(deadline) {
		conn, err := net.DialTimeout("tcp", fmt.Sprintf("127.0.0.1:%d", p), 100*time.Millisecond)
		if err == nil {
			conn.Close()
			return nil
		}
		time.Sleep(50 * time.Millisecond)
	}
	return fmt.Errorf("core not ready on port %d after %v", p, timeout)
}

func waitForSocksOrExit(p int, timeout time.Duration, exited <-chan struct{}) (bool, error) {
	deadline := time.Now().Add(timeout)
	for time.Now().Before(deadline) {
		select {
		case <-exited:
			return true, fmt.Errorf("core exited before port %d was ready", p)
		default:
		}
		conn, err := net.DialTimeout("tcp", fmt.Sprintf("127.0.0.1:%d", p), 100*time.Millisecond)
		if err == nil {
			conn.Close()
			return false, nil
		}
		time.Sleep(50 * time.Millisecond)
	}
	return false, fmt.Errorf("core not ready on port %d after %v", p, timeout)
}

func cleanStreamSettings(ss map[string]interface{}) map[string]interface{} {
	clean := make(map[string]interface{})
	for k, v := range ss {
		if allowedStreamFields[k] && v != nil {
			clean[k] = v
		}
	}
	stripInsecureTLS(clean)
	return clean
}

func getDialerProxy(outMap map[string]interface{}) string {
	ss, ok := outMap["streamSettings"].(map[string]interface{})
	if !ok {
		return ""
	}
	sockopt, ok := ss["sockopt"].(map[string]interface{})
	if !ok {
		return ""
	}
	dp, _ := sockopt["dialerProxy"].(string)
	return dp
}

func base64DecodeAny(s string) ([]byte, error) {
	s = strings.TrimSpace(s)
	padded := s
	switch len(padded) % 4 {
	case 2:
		padded += "=="
	case 3:
		padded += "="
	}
	if b, err := base64.StdEncoding.DecodeString(padded); err == nil {
		return b, nil
	}
	normalized := strings.NewReplacer("-", "+", "_", "/").Replace(padded)
	if b, err := base64.StdEncoding.DecodeString(normalized); err == nil {
		return b, nil
	}
	if b, err := base64.RawStdEncoding.DecodeString(s); err == nil {
		return b, nil
	}
	if b, err := base64.RawURLEncoding.DecodeString(s); err == nil {
		return b, nil
	}
	return nil, fmt.Errorf("cannot base64 decode input")
}

func validateURLConfig(rawURL string) error {
	parts := strings.SplitN(rawURL, "://", 2)
	if len(parts) != 2 || parts[1] == "" {
		return fmt.Errorf("not a valid proxy URL format")
	}
	scheme := strings.ToLower(parts[0])
	validSchemes := map[string]bool{"vless": true, "vmess": true, "trojan": true, "ss": true, "shadowsocks": true}
	if !validSchemes[scheme] {
		return fmt.Errorf("unsupported protocol '%s' — supported: vless, vmess, trojan, ss", scheme)
	}
	lowerURL := strings.ToLower(rawURL)
	for _, p := range urlPlaceholders {
		if strings.Contains(lowerURL, strings.ToLower(p)) {
			return fmt.Errorf("config contains placeholder value '%s' — please replace with your real config", p)
		}
	}
	if _, err := buildOutboundFromURL(rawURL, preflightPlaceholderIP, 0); err != nil {
		return err
	}
	return nil
}

func validateJSONConfig(content string) error {
	var cfg map[string]interface{}
	if err := json.Unmarshal([]byte(content), &cfg); err != nil {
		return fmt.Errorf("invalid JSON: %v", err)
	}
	inboundsRaw, ok := cfg["inbounds"]
	if !ok {
		return fmt.Errorf("config missing 'inbounds' field")
	}
	inbounds, ok := inboundsRaw.([]interface{})
	if !ok || len(inbounds) == 0 {
		return fmt.Errorf("'inbounds' must be a non-empty array")
	}
	hasSocks := false
	for _, in := range inbounds {
		inMap, ok := in.(map[string]interface{})
		if !ok {
			continue
		}
		proto, _ := inMap["protocol"].(string)
		proto = strings.ToLower(proto)
		if proto == "socks" || proto == "mixed" {
			hasSocks = true
			break
		}
	}
	if !hasSocks {
		return fmt.Errorf("config has no socks or mixed inbound — please add a socks or mixed inbound")
	}
	outboundsRaw, ok := cfg["outbounds"]
	if !ok {
		return fmt.Errorf("config missing 'outbounds' field")
	}
	outbounds, ok := outboundsRaw.([]interface{})
	if !ok || len(outbounds) == 0 {
		return fmt.Errorf("'outbounds' must be a non-empty array")
	}
	skipProtos := map[string]bool{"freedom": true, "blackhole": true, "dns": true}
	var proxyOut map[string]interface{}
	for _, out := range outbounds {
		outMap, ok := out.(map[string]interface{})
		if !ok {
			continue
		}
		proto, _ := outMap["protocol"].(string)
		if !skipProtos[strings.ToLower(proto)] && proto != "" {
			proxyOut = outMap
			break
		}
	}
	if proxyOut == nil {
		return fmt.Errorf("config has no proxy outbound — add a vless, vmess, trojan or shadowsocks outbound")
	}
	cfgBytes, _ := json.Marshal(cfg)
	cfgStr := string(cfgBytes)
	for _, p := range jsonPlaceholders {
		if strings.Contains(cfgStr, p) {
			return fmt.Errorf("config contains placeholder value '%s' — please replace with your real config", p)
		}
	}
	tempPath, _, err := createTempConfigFromContent(content, false, preflightPlaceholderIP, 1080, 0)
	if err != nil {
		return err
	}
	os.Remove(tempPath)
	return nil
}

func validateJSONConfigFile() error {
	data, err := os.ReadFile(xrayJSONConfigPath)
	if err != nil {
		return fmt.Errorf("no config found — please edit config/xray_config.txt (URL) or config/xray_config.json (JSON)")
	}
	content := strings.TrimSpace(string(data))
	if content == "" {
		return fmt.Errorf("config/xray_config.json is empty — please add your config")
	}
	if err := validateJSONConfig(content); err != nil {
		return fmt.Errorf("invalid JSON config in xray_config.json: %v", err)
	}
	return nil
}

func ValidateXrayConfig() error {
	if activeXrayFormat() == XrayFormatJSON {
		return validateJSONConfigFile()
	}
	if data, err := os.ReadFile(xrayURLConfigPath); err == nil {
		content := strings.TrimSpace(string(data))
		for _, line := range strings.Split(content, "\n") {
			line = strings.TrimSpace(line)
			if line == "" || strings.HasPrefix(line, "#") {
				continue
			}
			if err := validateURLConfig(line); err != nil {
				return fmt.Errorf("invalid URL config in xray_config.txt: %v", err)
			}
			return nil
		}
	}
	return validateJSONConfigFile()
}

func readXrayConfig() (string, bool, error) {
	if activeXrayFormat() == XrayFormatJSON {
		if data, err := os.ReadFile(xrayJSONConfigPath); err == nil {
			return strings.TrimSpace(string(data)), false, nil
		}
	}
	if data, err := os.ReadFile(xrayURLConfigPath); err == nil {
		content := strings.TrimSpace(string(data))
		for _, line := range strings.Split(content, "\n") {
			line = strings.TrimSpace(line)
			if line == "" || strings.HasPrefix(line, "#") {
				continue
			}
			return line, true, nil
		}
	}
	data, err := os.ReadFile(xrayJSONConfigPath)
	if err != nil {
		return "", false, fmt.Errorf("no config found: checked %s and %s", xrayURLConfigPath, xrayJSONConfigPath)
	}
	return strings.TrimSpace(string(data)), false, nil
}

func parseVlessURL(rawURL string, scanIP string, override int) (map[string]interface{}, error) {
	u, err := url.Parse(stripFragment(rawURL))
	if err != nil {
		return nil, fmt.Errorf("invalid VLESS URL: %v", err)
	}
	uuid := u.User.Username()
	if uuid == "" {
		return nil, fmt.Errorf("config missing UUID")
	}
	if u.Hostname() == "" {
		return nil, fmt.Errorf("config missing server address")
	}
	p, err := linkPort(u, override)
	if err != nil {
		return nil, err
	}
	q, err := parseLinkParams(u.RawQuery)
	if err != nil {
		return nil, err
	}
	ss, err := buildStreamFromParams(q, "", p, override)
	if err != nil {
		return nil, err
	}
	flow := q["flow"]
	if sec, _ := ss["security"].(string); sec != "tls" && sec != "reality" {
		flow = ""
	}
	encryption := q["encryption"]
	if encryption == "" {
		encryption = "none"
	}
	user := map[string]interface{}{
		"id": uuid, "encryption": encryption, "level": float64(8),
	}
	if flow != "" {
		user["flow"] = flow
	}
	settings := map[string]interface{}{
		"vnext": []interface{}{
			map[string]interface{}{
				"address": scanIP, "port": float64(p),
				"users": []interface{}{user},
			},
		},
	}
	return map[string]interface{}{
		"protocol":       "vless",
		"settings":       settings,
		"streamSettings": ss,
		"tag":            "proxy",
	}, nil
}

func parseVmessURL(rawURL string, scanIP string, override int) (map[string]interface{}, error) {
	encoded := strings.TrimPrefix(stripFragment(rawURL), "vmess://")
	decoded, err := base64DecodeAny(encoded)
	if err != nil {
		return nil, fmt.Errorf("invalid vmess URL: cannot decode base64 content")
	}
	var v map[string]interface{}
	if err := json.Unmarshal(decoded, &v); err != nil {
		return nil, fmt.Errorf("invalid vmess URL: cannot parse inner JSON")
	}
	id, _ := v["id"].(string)
	if id == "" {
		return nil, fmt.Errorf("vmess config missing 'id' field")
	}
	if add, _ := v["add"].(string); add == "" {
		return nil, fmt.Errorf("vmess config missing server address ('add' field)")
	}
	p := xrayPort
	switch pv := v["port"].(type) {
	case float64:
		p = int(pv)
	case string:
		pInt, e := strconv.Atoi(strings.TrimSpace(pv))
		if e != nil {
			return nil, fmt.Errorf("invalid server port '%s' — it must be a number between 1 and 65535", pv)
		}
		p = pInt
	}
	if p < 1 || p > 65535 {
		return nil, fmt.Errorf("invalid server port %d — it must be a number between 1 and 65535", p)
	}
	if override != 0 {
		p = override
	}
	aid := 0
	switch a := v["aid"].(type) {
	case float64:
		aid = int(a)
	case string:
		if aInt, e := strconv.Atoi(a); e == nil {
			aid = aInt
		}
	}
	security, _ := v["scy"].(string)
	if security == "" {
		security = "auto"
	}
	str := func(key string) string {
		s, _ := v[key].(string)
		return strings.TrimSpace(s)
	}
	q := map[string]string{
		"type": str("net"), "security": str("tls"), "sni": str("sni"),
		"fp": str("fp"), "alpn": str("alpn"), "path": str("path"),
		"host": str("host"), "mode": str("mode"), "extra": str("extra"),
		"servicename": str("servicename"), "authority": str("authority"),
	}
	ss, err := buildStreamFromParams(q, "", p, override)
	if err != nil {
		return nil, err
	}
	settings := map[string]interface{}{
		"vnext": []interface{}{
			map[string]interface{}{
				"address": scanIP, "port": float64(p),
				"users": []interface{}{
					map[string]interface{}{
						"id": id, "alterId": float64(aid),
						"security": security, "level": float64(8),
					},
				},
			},
		},
	}
	return map[string]interface{}{
		"protocol":       "vmess",
		"settings":       settings,
		"streamSettings": ss,
		"tag":            "proxy",
	}, nil
}

func parseTrojanURL(rawURL string, scanIP string, override int) (map[string]interface{}, error) {
	u, err := url.Parse(stripFragment(rawURL))
	if err != nil {
		return nil, fmt.Errorf("invalid config URL: %v", err)
	}
	password := u.User.Username()
	if password == "" {
		return nil, fmt.Errorf("config missing password")
	}
	if u.Hostname() == "" {
		return nil, fmt.Errorf("config missing server address")
	}
	p, err := linkPort(u, override)
	if err != nil {
		return nil, err
	}
	q, err := parseLinkParams(u.RawQuery)
	if err != nil {
		return nil, err
	}
	ss, err := buildStreamFromParams(q, "tls", p, override)
	if err != nil {
		return nil, err
	}
	settings := map[string]interface{}{
		"servers": []interface{}{
			map[string]interface{}{
				"address": scanIP, "port": float64(p),
				"password": password, "level": float64(8),
			},
		},
	}
	return map[string]interface{}{
		"protocol":       "trojan",
		"settings":       settings,
		"streamSettings": ss,
		"tag":            "proxy",
	}, nil
}

func buildOutboundFromURL(rawURL string, scanIP string, override int) (map[string]interface{}, error) {
	scheme := strings.ToLower(strings.SplitN(rawURL, "://", 2)[0])
	var (
		outbound map[string]interface{}
		err      error
	)
	switch scheme {
	case "vless":
		outbound, err = parseVlessURL(rawURL, scanIP, override)
	case "vmess":
		outbound, err = parseVmessURL(rawURL, scanIP, override)
	case "trojan":
		outbound, err = parseTrojanURL(rawURL, scanIP, override)
	case "ss", "shadowsocks":
		outbound, err = parseSSURL(rawURL, scanIP, override)
	default:
		return nil, fmt.Errorf("unsupported scheme: %s", scheme)
	}
	if err != nil {
		return nil, err
	}
	if err := validateOutbound(outbound); err != nil {
		return nil, err
	}
	return outbound, nil
}

func parseSSURL(rawURL string, scanIP string, override int) (map[string]interface{}, error) {
	var method, password string
	p := xrayPort
	rawURL = stripFragment(rawURL)
	u, parseErr := url.Parse(rawURL)
	if parseErr == nil && u.Host != "" {
		userInfo := u.User.String()
		if decoded, err := base64DecodeAny(userInfo); err == nil {
			parts := strings.SplitN(string(decoded), ":", 2)
			if len(parts) == 2 {
				method = parts[0]
				password = parts[1]
			}
		} else {
			parts := strings.SplitN(userInfo, ":", 2)
			if len(parts) == 2 {
				method = parts[0]
				password = parts[1]
			}
		}
		if ps := u.Port(); ps != "" {
			pInt, e := strconv.Atoi(ps)
			if e != nil || pInt < 1 || pInt > 65535 {
				return nil, fmt.Errorf("invalid server port '%s' — it must be a number between 1 and 65535", ps)
			}
			p = pInt
		}
	} else {
		encoded := strings.TrimPrefix(rawURL, "ss://")
		if idx := strings.Index(encoded, "#"); idx != -1 {
			encoded = encoded[:idx]
		}
		decoded, err := base64DecodeAny(encoded)
		if err != nil {
			return nil, fmt.Errorf("failed to decode config: %v", err)
		}
		decodedStr := string(decoded)
		atIdx := strings.LastIndex(decodedStr, "@")
		if atIdx == -1 {
			return nil, fmt.Errorf("invalid config format: missing @")
		}
		userPart := decodedStr[:atIdx]
		hostPart := decodedStr[atIdx+1:]
		parts := strings.SplitN(userPart, ":", 2)
		if len(parts) == 2 {
			method = parts[0]
			password = parts[1]
		}
		hostParts := strings.SplitN(hostPart, ":", 2)
		if len(hostParts) == 2 {
			if pInt, e := strconv.Atoi(hostParts[1]); e == nil {
				p = pInt
			}
		}
	}
	if override != 0 {
		p = override
	}
	if method == "" {
		return nil, fmt.Errorf("config: could not parse method/password")
	}
	settings := map[string]interface{}{
		"servers": []interface{}{
			map[string]interface{}{
				"address": scanIP, "port": float64(p),
				"method": method, "password": password, "level": float64(8),
			},
		},
	}
	return map[string]interface{}{
		"protocol": "shadowsocks", "settings": settings, "tag": "proxy",
	}, nil
}

func buildBaseConfig(inbound, outbound map[string]interface{}) map[string]interface{} {
	return map[string]interface{}{
		"log":      map[string]interface{}{"loglevel": "none"},
		"inbounds": []interface{}{inbound},
		"outbounds": []interface{}{
			outbound,
			map[string]interface{}{"protocol": "freedom", "settings": map[string]interface{}{}, "tag": "direct"},
			map[string]interface{}{"protocol": "blackhole", "settings": map[string]interface{}{"response": map[string]interface{}{"type": "http"}}, "tag": "block"},
		},
		"routing": map[string]interface{}{
			"domainStrategy": "AsIs",
			"rules":          []interface{}{map[string]interface{}{"type": "field", "outboundTag": "proxy", "network": "tcp,udp"}},
		},
	}
}

func writeTempConfig(cfg map[string]interface{}) (string, error) {
	data, err := json.MarshalIndent(cfg, "", "  ")
	if err != nil {
		return "", fmt.Errorf("failed to marshal config: %v", err)
	}
	tempFile, err := os.CreateTemp("", "xray_cfg_*.json")
	if err != nil {
		return "", fmt.Errorf("failed to create temp file: %v", err)
	}
	if _, err := tempFile.Write(data); err != nil {
		tempFile.Close()
		os.Remove(tempFile.Name())
		return "", fmt.Errorf("failed to write temp config: %v", err)
	}
	tempFile.Close()
	return tempFile.Name(), nil
}

func buildConfigFromURL(rawURL string, scanIP string, socksPort int, override int) (string, *xraySocksInfo, error) {
	socksInfo := &xraySocksInfo{Address: "127.0.0.1", Port: socksPort}
	inbound := map[string]interface{}{
		"protocol": "socks", "listen": "127.0.0.1", "port": float64(socksPort),
		"settings": map[string]interface{}{"auth": "noauth", "udp": false},
	}
	outbound, err := buildOutboundFromURL(rawURL, scanIP, override)
	if err != nil {
		return "", nil, err
	}
	fp, writeErr := writeTempConfig(buildBaseConfig(inbound, outbound))
	if writeErr != nil {
		return "", nil, writeErr
	}
	return fp, socksInfo, nil
}

func createTempConfigWithIP(ip string, socksPort int, override int) (string, *xraySocksInfo, error) {
	content, isURL, err := readXrayConfig()
	if err != nil {
		return "", nil, err
	}
	return createTempConfigFromContent(content, isURL, ip, socksPort, override)
}

func createTempConfigFromContent(content string, isURL bool, ip string, socksPort int, override int) (string, *xraySocksInfo, error) {
	if isURL {
		return buildConfigFromURL(content, ip, socksPort, override)
	}
	var cfg map[string]interface{}
	if err := json.Unmarshal([]byte(content), &cfg); err != nil {
		return "", nil, fmt.Errorf("invalid JSON in config: %v", err)
	}
	inboundsRaw, ok := cfg["inbounds"]
	if !ok {
		return "", nil, fmt.Errorf("no 'inbounds' field in config")
	}
	inboundsSlice, ok := inboundsRaw.([]interface{})
	if !ok {
		return "", nil, fmt.Errorf("'inbounds' is not an array")
	}
	socksInfo := &xraySocksInfo{Address: "127.0.0.1", Port: socksPort}
	var newInbounds []interface{}
	for _, in := range inboundsSlice {
		inMap, ok := in.(map[string]interface{})
		if !ok {
			continue
		}
		protocol, _ := inMap["protocol"].(string)
		protocol = strings.ToLower(protocol)
		if protocol != "socks" && protocol != "mixed" {
			continue
		}
		cleanInbound := map[string]interface{}{
			"protocol": protocol, "listen": "127.0.0.1", "port": float64(socksPort),
			"settings": map[string]interface{}{"auth": "noauth", "udp": false},
		}
		if listen, ok := inMap["listen"].(string); ok && listen != "" {
			cleanInbound["listen"] = listen
			socksInfo.Address = listen
		}
		if settings, ok := inMap["settings"].(map[string]interface{}); ok {
			if auth, _ := settings["auth"].(string); auth == "password" {
				if accounts, ok := settings["accounts"].([]interface{}); ok && len(accounts) > 0 {
					if acc, ok := accounts[0].(map[string]interface{}); ok {
						user, _ := acc["user"].(string)
						pass, _ := acc["pass"].(string)
						if user != "" && pass != "" {
							socksInfo.User = user
							socksInfo.Pass = pass
							cleanInbound["settings"] = map[string]interface{}{
								"auth": "password", "udp": false,
								"accounts": []interface{}{map[string]interface{}{"user": user, "pass": pass}},
							}
						}
					}
				}
			}
		}
		newInbounds = append(newInbounds, cleanInbound)
		break
	}
	if len(newInbounds) == 0 {
		return "", nil, fmt.Errorf("no socks or mixed inbound found in config")
	}
	outboundsRaw, ok := cfg["outbounds"]
	if !ok {
		return "", nil, fmt.Errorf("no 'outbounds' field in config")
	}
	outboundsSlice, ok := outboundsRaw.([]interface{})
	if !ok {
		return "", nil, fmt.Errorf("'outbounds' is not an array")
	}
	skipProtocols := map[string]bool{"freedom": true, "blackhole": true, "dns": true}
	var proxyOutbound map[string]interface{}
	outboundsByTag := make(map[string]map[string]interface{})
	for _, out := range outboundsSlice {
		outMap, ok := out.(map[string]interface{})
		if !ok {
			continue
		}
		tag, _ := outMap["tag"].(string)
		if tag != "" {
			outboundsByTag[tag] = outMap
		}
		protocol, _ := outMap["protocol"].(string)
		if !skipProtocols[strings.ToLower(protocol)] && proxyOutbound == nil {
			proxyOutbound = outMap
		}
	}
	if proxyOutbound == nil {
		return "", nil, fmt.Errorf("no supported proxy outbound found in config")
	}
	protocol, _ := proxyOutbound["protocol"].(string)
	if raw, has := proxyOutbound["streamSettings"]; has && raw != nil {
		if _, isObj := raw.(map[string]interface{}); !isObj {
			return "", nil, fmt.Errorf("'streamSettings' must be a JSON object")
		}
	}
	settings, ok := proxyOutbound["settings"].(map[string]interface{})
	if !ok {
		return "", nil, fmt.Errorf("proxy outbound has no 'settings' field")
	}
	ipUpdated := false
	switch strings.ToLower(protocol) {
	case "vless", "vmess":
		vnextRaw, ok := settings["vnext"]
		if !ok && strings.ToLower(protocol) == "vless" && settings["address"] != nil {
			settings["address"] = ip
			if override != 0 {
				settings["port"] = float64(override)
			}
			if ss, ok := proxyOutbound["streamSettings"].(map[string]interface{}); ok {
				currentSecurity, _ := ss["security"].(string)
				finalSecurity := adjustSecurityForPort(currentSecurity, override, override)
				if strings.ToLower(finalSecurity) != "tls" && strings.ToLower(finalSecurity) != "reality" {
					delete(settings, "flow")
				}
			} else {
				delete(settings, "flow")
			}
			ipUpdated = true
			break
		}
		if !ok {
			return "", nil, fmt.Errorf("outbound missing 'vnext'")
		}
		vnextSlice, ok := vnextRaw.([]interface{})
		if !ok || len(vnextSlice) == 0 {
			return "", nil, fmt.Errorf("outbound 'vnext' is empty")
		}
		server, ok := vnextSlice[0].(map[string]interface{})
		if !ok {
			return "", nil, fmt.Errorf("outbound server entry is invalid")
		}
		server["address"] = ip
		if override != 0 {
			server["port"] = float64(override)
		}
		if strings.ToLower(protocol) == "vless" {
			finalSecurity := ""
			if ss, ok := proxyOutbound["streamSettings"].(map[string]interface{}); ok {
				currentSecurity, _ := ss["security"].(string)
				finalSecurity = adjustSecurityForPort(currentSecurity, override, override)
			}
			if strings.ToLower(finalSecurity) != "tls" && strings.ToLower(finalSecurity) != "reality" {
				if usersRaw, ok := server["users"].([]interface{}); ok {
					for _, uRaw := range usersRaw {
						if um, ok := uRaw.(map[string]interface{}); ok {
							delete(um, "flow")
						}
					}
				}
			}
		}
		vnextSlice[0] = server
		settings["vnext"] = vnextSlice
		ipUpdated = true
	case "trojan", "shadowsocks":
		serversRaw, ok := settings["servers"]
		if !ok {
			return "", nil, fmt.Errorf("outbound missing 'servers'")
		}
		serversSlice, ok := serversRaw.([]interface{})
		if !ok || len(serversSlice) == 0 {
			return "", nil, fmt.Errorf("outbound 'servers' is empty")
		}
		server, ok := serversSlice[0].(map[string]interface{})
		if !ok {
			return "", nil, fmt.Errorf("outbound server entry is invalid")
		}
		server["address"] = ip
		if override != 0 {
			server["port"] = float64(override)
		}
		serversSlice[0] = server
		settings["servers"] = serversSlice
		ipUpdated = true
	}
	if !ipUpdated {
		return "", nil, fmt.Errorf("unsupported proxy protocol: %s", protocol)
	}
	cleanedProxy := map[string]interface{}{
		"protocol": proxyOutbound["protocol"], "settings": settings, "tag": "proxy",
	}
	var dialerProxyTag string
	if ss, ok := proxyOutbound["streamSettings"].(map[string]interface{}); ok {
		cleanedSS := cleanStreamSettings(ss)
		cleanedSS = adjustStreamSettingsSecurity(cleanedSS, protocol, override)
		cleanedProxy["streamSettings"] = cleanedSS
		dialerProxyTag = getDialerProxy(cleanedProxy)
	}
	if err := validateOutbound(cleanedProxy); err != nil {
		return "", nil, err
	}
	if mux, ok := proxyOutbound["mux"].(map[string]interface{}); ok {
		if enabled, _ := mux["enabled"].(bool); !enabled {
			cleanedProxy["mux"] = map[string]interface{}{"enabled": false}
		}
	}
	newOutbounds := []interface{}{
		cleanedProxy,
		map[string]interface{}{"protocol": "freedom", "settings": map[string]interface{}{}, "tag": "direct"},
		map[string]interface{}{"protocol": "blackhole", "settings": map[string]interface{}{"response": map[string]interface{}{"type": "http"}}, "tag": "block"},
	}
	if dialerProxyTag != "" {
		if refOut, found := outboundsByTag[dialerProxyTag]; found {
			cleanRef := map[string]interface{}{"protocol": refOut["protocol"], "tag": dialerProxyTag}
			if refSettings, ok := refOut["settings"].(map[string]interface{}); ok {
				cleanRef["settings"] = refSettings
			}
			if refSS, ok := refOut["streamSettings"].(map[string]interface{}); ok {
				cleanRef["streamSettings"] = cleanStreamSettings(refSS)
			}
			newOutbounds = append(newOutbounds, cleanRef)
		}
	}
	cleanCfg := map[string]interface{}{
		"log":      map[string]interface{}{"loglevel": "none"},
		"inbounds": newInbounds, "outbounds": newOutbounds,
		"routing": map[string]interface{}{
			"domainStrategy": "AsIs",
			"rules":          []interface{}{map[string]interface{}{"type": "field", "outboundTag": "proxy", "network": "tcp,udp"}},
		},
	}
	filePath, writeErr := writeTempConfig(cleanCfg)
	if writeErr != nil {
		return "", nil, writeErr
	}
	return filePath, socksInfo, nil
}

func createSocksDialer(socksInfo *xraySocksInfo) (proxy.Dialer, error) {
	addr := fmt.Sprintf("%s:%d", socksInfo.Address, socksInfo.Port)
	if socksInfo.User != "" && socksInfo.Pass != "" {
		auth := proxy.Auth{User: socksInfo.User, Password: socksInfo.Pass}
		return proxy.SOCKS5("tcp", addr, &auth, proxy.Direct)
	}
	return proxy.SOCKS5("tcp", addr, nil, proxy.Direct)
}

func makeTestHTTPClient(socksInfo *xraySocksInfo, timeout time.Duration) (*http.Client, error) {
	dialer, err := createSocksDialer(socksInfo)
	if err != nil {
		return nil, err
	}
	return &http.Client{
		Transport: &http.Transport{
			DialContext: func(ctx context.Context, network, addr string) (net.Conn, error) {
				return dialer.Dial(network, addr)
			},
			TLSClientConfig:       &tls.Config{InsecureSkipVerify: true},
			TLSHandshakeTimeout:   10 * time.Second,
			ResponseHeaderTimeout: 10 * time.Second,
			DisableKeepAlives:     true,
		},
		Timeout: timeout,
		CheckRedirect: func(req *http.Request, via []*http.Request) error {
			return http.ErrUseLastResponse
		},
	}, nil
}

func SelfTestXray() error {
	testPort, err := findFreePort()
	if err != nil {
		return fmt.Errorf("Failed to find free port for self-test: %v", err)
	}
	cfg := map[string]interface{}{
		"log":       map[string]interface{}{"loglevel": "warning"},
		"inbounds":  []interface{}{map[string]interface{}{"listen": "127.0.0.1", "port": float64(testPort), "protocol": "socks", "settings": map[string]interface{}{"udp": false}}},
		"outbounds": []interface{}{map[string]interface{}{"protocol": "freedom"}},
	}
	cfgPath, err := writeTempConfig(cfg)
	if err != nil {
		return fmt.Errorf("Failed to write self-test config: %v", err)
	}
	defer os.Remove(cfgPath)
	cmd := exec.Command("./xray/xray", "run", "-c", cfgPath)
	cmd.SysProcAttr = &syscall.SysProcAttr{Setpgid: true}
	var out bytes.Buffer
	cmd.Stdout = &out
	cmd.Stderr = &out
	if err := cmd.Start(); err != nil {
		return fmt.Errorf("Failed to start core binary. Make sure it exists at ./xray/xray and is executable.\nError: %v", err)
	}
	err = waitForSocksReady(testPort, 6*time.Second)
	if cmd.Process != nil {
		syscall.Kill(-cmd.Process.Pid, syscall.SIGKILL)
		cmd.Wait()
	}
	if err != nil {
		errOutput := strings.TrimSpace(out.String())
		if errOutput != "" {
			return fmt.Errorf("Core failed to bind port within 6 seconds.\nOutput:\n%s", errOutput)
		}
		return fmt.Errorf("Core failed to bind port within 6 seconds.\nTry restarting the terminal and running again.")
	}
	return nil
}

func diagLabel(ip *net.IPAddr, port int) string {
	if MultiPort() && port > 0 {
		return net.JoinHostPort(ip.String(), strconv.Itoa(port))
	}
	return ip.String()
}

func testIPViaXray(ip *net.IPAddr, port int) (recv int, totalDelay time.Duration) {
	label := diagLabel(ip, port)
	socksPort, err := findFreePort()
	if err != nil {
		recordDiag("configError", label, "no free port available")
		return
	}
	configPath, socksInfo, err := createTempConfigWithIP(ip.String(), socksPort, port)
	if err != nil {
		recordDiag("configError", label, fmt.Sprintf("build config: %v", err))
		return
	}
	defer os.Remove(configPath)
	cmd := exec.Command("./xray/xray", "run", "-c", configPath)
	cmd.SysProcAttr = &syscall.SysProcAttr{Setpgid: true}
	var stderrBuf bytes.Buffer
	cmd.Stdout = io.Discard
	cmd.Stderr = &stderrBuf
	if err := cmd.Start(); err != nil {
		recordDiag("configError", label, fmt.Sprintf("start core: %v", err))
		return
	}
	exited := make(chan struct{})
	go func() {
		cmd.Wait()
		close(exited)
	}()
	defer func() {
		if cmd.Process != nil {
			syscall.Kill(-cmd.Process.Pid, syscall.SIGKILL)
		}
		<-exited
		time.Sleep(xrayKillSleep)
	}()
	if coreExited, err := waitForSocksOrExit(socksPort, xraySocksReadyTimeout, exited); err != nil {
		if coreExited {
			detail := summarizeCoreOutput(stderrBuf.String())
			if detail == "" {
				detail = "core exited during startup"
			}
			recordDiag("configError", label, "core rejected config: "+detail)
			return
		}
		stderrOut := strings.TrimSpace(stderrBuf.String())
		recordDiag("startupTimeout", label, stderrOut)
		return
	}
	httpClient, httpErr := makeTestHTTPClient(socksInfo, xrayPingTimeout)
	if httpErr != nil {
		recordDiag("configError", label, fmt.Sprintf("dialer: %v", httpErr))
		return
	}
	start := time.Now()
	resp, err := httpClient.Get("https://www.gstatic.com/generate_204")
	if err != nil {
		recordDiag("httpError", label, fmt.Sprintf("tunnel: %v", err))
		return
	}
	io.Copy(io.Discard, resp.Body)
	resp.Body.Close()
	if resp.StatusCode == 200 || resp.StatusCode == 204 {
		recv = 1
		totalDelay = time.Since(start)
	} else {
		recordDiag("wrongStatus", label, fmt.Sprintf("status %d", resp.StatusCode))
	}
	return
}

func PingIPsViaXray(stopCh <-chan struct{}, ips []CompactIP, workers int, cp *Checkpoint, existingResults []PingResult) []PingResult {
	if _, err := os.Stat("./xray/xray"); os.IsNotExist(err) {
		color.New(color.FgRed).Println("ERROR: Core binary not found at ./xray/xray")
		return nil
	}
	resetXrayDiag()
	var results []PingResult
	var mu sync.Mutex
	total := len(ips)
	processedCount := 0
	baseIndex := 0
	if cp != nil {
		baseIndex = cp.ProgressIndex
	}
	ports := xrayPorts()
	saveInterval := saveIntervalMode2 / len(ports)
	if saveInterval < 1 {
		saveInterval = 1
	}
	if len(ports) > 1 {
		color.New(color.FgCyan).Printf("Start latency test (Xray mode - %d workers, %d ports, timeout %v per test)\n", workers, len(ports), xrayPingTimeout)
	} else {
		color.New(color.FgCyan).Printf("Start latency test (Xray mode - %d workers, timeout %v per IP)\n", workers, xrayPingTimeout)
	}
	bar := newBar(total, "Available:", "")
	ipChan := make(chan CompactIP, total)
	for _, cip := range ips {
		select {
		case <-stopCh:
		default:
			ipChan <- cip
		}
	}
	close(ipChan)
	var wg sync.WaitGroup
	for w := 0; w < workers; w++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for compIP := range ipChan {
				select {
				case <-stopCh:
					return
				default:
				}
				ipAddr := compIP.ToNetIPAddr()
				var found []PingResult
				for i, p := range ports {
					if i > 0 {
						stopped := false
						select {
						case <-stopCh:
							stopped = true
						default:
						}
						if stopped {
							break
						}
					}
					recv, totalDelay := testIPViaXray(ipAddr, p)
					if recv > 0 {
						found = append(found, PingResult{
							IP:       ipAddr,
							Port:     p,
							Sended:   xrayPingTimes,
							Received: recv,
							Delay:    totalDelay,
						})
					}
				}
				mu.Lock()
				processedCount++
				results = append(results, found...)
				bar.grow(1, strconv.Itoa(len(results)))
				if cp != nil && processedCount%saveInterval == 0 {
					cp.ProgressIndex = baseIndex + processedCount
					merged := make([]PingResult, 0, len(existingResults)+len(results))
					merged = append(merged, existingResults...)
					merged = append(merged, results...)
					cp.SetPingResults(merged)
					cp.Save()
				}
				mu.Unlock()
			}
		}()
	}
	wg.Wait()
	bar.done()
	sort.Slice(results, func(i, j int) bool {
		return results[i].Delay < results[j].Delay
	})
	fmt.Println()
	diagInfo := GetXrayDiagInfo()
	if diagInfo != "" {
		color.New(color.FgYellow).Print(diagInfo)
	}
	if len(ports) > 1 {
		color.New(color.FgGreen).Printf("Latency test completed (Xray): %d responsive IP:Port pairs found (%d unique IPs)\n\n", len(results), countUniqueIPs(results))
	} else {
		color.New(color.FgGreen).Printf("Latency test completed (Xray): %d responsive IPs found\n\n", len(results))
	}
	return results
}

func downloadSpeedViaXray(ip *net.IPAddr, port int) float64 {
	bytesPerSec := downloadHandler(ip, speedPortFor(port))
	return bytesPerSec / (1024 * 1024)
}

func uploadSpeedViaXray(ip *net.IPAddr, port int) float64 {
	bytesPerSec := uploadHandler(ip, speedPortFor(port))
	return bytesPerSec / (1024 * 1024)
}

func SpeedTestViaXray(stopCh <-chan struct{}, pingResults []PingResult) []IPResult {
	barBase := len(pingResults)
	pingResults = selectSpeedCandidates(pingResults, xrayTestNum)
	testCount := xrayTestNum
	testNum := testCount
	if len(pingResults) < testCount {
		testNum = len(pingResults)
		testCount = testNum
	}
	barPadding := "     "
	for i := 0; i < len(strconv.Itoa(barBase)); i++ {
		barPadding += " "
	}
	color.New(color.FgCyan).Printf("Start download & upload speed test (Xray mode, Number: %d, Queue: %d)\n", testCount, testNum)
	bar := newBar(testCount, barPadding, "")
	var results []IPResult
	for i := 0; i < testNum; i++ {
		select {
		case <-stopCh:
			goto done
		default:
		}
		pr := pingResults[i]
		downloadMBps := downloadSpeedViaXray(pr.IP, pr.Port)
		uploadMBps := uploadSpeedViaXray(pr.IP, pr.Port)
		bar.grow(1, "")
		results = append(results, IPResult{
			IP:            pr.IP,
			Port:          pr.Port,
			Sended:        pr.Sended,
			Received:      pr.Received,
			LossRate:      pr.GetLossRate(),
			Delay:         int(pr.Delay.Milliseconds()),
			DownloadSpeed: downloadMBps * 1024 * 1024,
			UploadSpeed:   uploadMBps * 1024 * 1024,
		})
		if len(results) == testCount {
			break
		}
	}
done:
	bar.done()
	if len(results) > 0 {
		sort.Slice(results, func(i, j int) bool {
			return results[i].DownloadSpeed+results[i].UploadSpeed > results[j].DownloadSpeed+results[j].UploadSpeed
		})
	}
	fmt.Println()
	if MultiPort() {
		color.New(color.FgGreen).Printf("Speed test completed (Xray): %d clean IP:Port pairs found\n\n", len(results))
	} else {
		color.New(color.FgGreen).Printf("Speed test completed (Xray): %d clean IPs found\n\n", len(results))
	}
	return results
}