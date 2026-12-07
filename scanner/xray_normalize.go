package scanner

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/url"
	"os"
	"os/exec"
	"strconv"
	"strings"
	"sync"
	"time"
)

const (
	preflightPlaceholderIP = "192.0.2.1"
	xrayPreflightTimeout   = 20 * time.Second
)

var xhttpModes = map[string]bool{
	"auto": true, "packet-up": true, "stream-up": true, "stream-one": true,
}

var linkNetworks = map[string]string{
	"tcp": "tcp", "raw": "tcp",
	"ws": "ws", "websocket": "ws",
	"grpc": "grpc", "gun": "grpc",
	"httpupgrade": "httpupgrade",
	"xhttp":       "xhttp", "splithttp": "xhttp",
}

var removedTransports = map[string]bool{
	"h2": true, "h3": true, "http": true, "quic": true,
}

var coreNetworks = map[string]bool{
	"raw": true, "tcp": true, "xhttp": true, "splithttp": true,
	"kcp": true, "mkcp": true, "grpc": true, "ws": true, "websocket": true,
	"httpupgrade": true, "hysteria": true, "masque": true, "xdrive": true,
}

var realityNetworks = map[string]bool{
	"raw": true, "tcp": true, "xhttp": true, "splithttp": true, "grpc": true,
}

var streamSettingsObjectKeys = []string{
	"tlsSettings", "realitySettings", "rawSettings", "tcpSettings",
	"xhttpSettings", "splithttpSettings", "kcpSettings", "grpcSettings",
	"wsSettings", "httpupgradeSettings", "hysteriaSettings", "masqueSettings",
	"xdriveSettings", "httpSettings", "quicSettings", "dsSettings", "sockopt",
	"finalmask",
}

var configNotesMu sync.Mutex
var configNotes []string

func recordConfigNote(note string) {
	configNotesMu.Lock()
	defer configNotesMu.Unlock()
	for _, n := range configNotes {
		if n == note {
			return
		}
	}
	configNotes = append(configNotes, note)
}

func resetConfigNotes() {
	configNotesMu.Lock()
	configNotes = nil
	configNotesMu.Unlock()
}

func currentConfigNotes() []string {
	configNotesMu.Lock()
	defer configNotesMu.Unlock()
	out := make([]string, len(configNotes))
	copy(out, configNotes)
	return out
}

const allowInsecureNote = "The option allowInsecure is no longer accepted by the Xray core and was ignored."

func stripFragment(raw string) string {
	if idx := strings.Index(raw, "#"); idx != -1 {
		return raw[:idx]
	}
	return raw
}

func parseLinkParams(rawQuery string) (map[string]string, error) {
	values, err := url.ParseQuery(rawQuery)
	if err != nil {
		return nil, fmt.Errorf("the link contains an invalid percent-encoded value or separator in its parameters (%v)", err)
	}
	params := make(map[string]string, len(values))
	for k, v := range values {
		if len(v) == 0 {
			continue
		}
		key := strings.ToLower(strings.TrimSpace(k))
		if _, exists := params[key]; exists {
			continue
		}
		params[key] = strings.TrimSpace(v[0])
	}
	return params, nil
}

func splitList(s string) []string {
	var out []string
	for _, part := range strings.Split(s, ",") {
		part = strings.TrimSpace(part)
		if part != "" {
			out = append(out, part)
		}
	}
	return out
}

func isTruthy(s string) bool {
	switch strings.ToLower(strings.TrimSpace(s)) {
	case "1", "true", "yes":
		return true
	}
	return false
}

func linkPort(u *url.URL, override int) (int, error) {
	p := xrayPort
	if ps := u.Port(); ps != "" {
		pInt, err := strconv.Atoi(ps)
		if err != nil || pInt < 1 || pInt > 65535 {
			return 0, fmt.Errorf("invalid server port '%s' — it must be a number between 1 and 65535", ps)
		}
		p = pInt
	}
	if override != 0 {
		p = override
	}
	return p, nil
}

func removedTransportError(network string) error {
	switch network {
	case "quic":
		return fmt.Errorf("transport 'quic' was removed from the Xray core — ask your provider for an XHTTP configuration (type=xhttp) instead")
	}
	return fmt.Errorf("transport '%s' was removed from the Xray core — ask your provider for an XHTTP configuration (type=xhttp) instead", network)
}

func buildStreamFromParams(q map[string]string, defaultSecurity string, port int, override int) (map[string]interface{}, error) {
	network := strings.ToLower(q["type"])
	if network == "" {
		network = "tcp"
	}
	if removedTransports[network] {
		return nil, removedTransportError(network)
	}
	normalizedNetwork, ok := linkNetworks[network]
	if !ok {
		return nil, fmt.Errorf("transport type '%s' is not supported in share links — supported: tcp, ws, grpc, httpupgrade, xhttp (use a JSON configuration for other transports)", network)
	}
	security := strings.ToLower(q["security"])
	if security == "" {
		security = defaultSecurity
	}
	security = strings.ToLower(adjustSecurityForPort(security, port, override))
	if security == "xtls" {
		return nil, fmt.Errorf("security 'xtls' was removed from the Xray core — use security=tls or security=reality with the xtls-rprx-vision flow instead")
	}
	if security != "" && security != "none" && security != "tls" && security != "reality" {
		return nil, fmt.Errorf("security type '%s' is not supported — supported: none, tls, reality", security)
	}
	if security == "reality" && !realityNetworks[normalizedNetwork] {
		return nil, fmt.Errorf("REALITY cannot be combined with transport '%s' — it works with tcp, xhttp and grpc only", normalizedNetwork)
	}
	sni := q["sni"]
	if sni == "" {
		sni = q["peer"]
	}
	fp := q["fp"]
	ss := map[string]interface{}{"network": normalizedNetwork}
	switch security {
	case "tls":
		tlsSettings := map[string]interface{}{}
		if sni != "" {
			tlsSettings["serverName"] = sni
		}
		if fp != "" {
			tlsSettings["fingerprint"] = fp
		}
		if alpn := splitList(q["alpn"]); len(alpn) > 0 {
			list := make([]interface{}, 0, len(alpn))
			for _, a := range alpn {
				list = append(list, a)
			}
			tlsSettings["alpn"] = list
		}
		if pcs := q["pcs"]; pcs != "" {
			tlsSettings["pinnedPeerCertSha256"] = pcs
		}
		if vcn := q["vcn"]; vcn != "" {
			tlsSettings["verifyPeerCertByName"] = vcn
		}
		if ech := q["ech"]; ech != "" {
			tlsSettings["echConfigList"] = ech
		}
		if isTruthy(q["allowinsecure"]) || isTruthy(q["insecure"]) {
			recordConfigNote(allowInsecureNote)
		}
		ss["security"] = "tls"
		ss["tlsSettings"] = tlsSettings
	case "reality":
		pbk := q["pbk"]
		if pbk == "" {
			return nil, fmt.Errorf("REALITY configuration is missing the public key (pbk parameter)")
		}
		realitySettings := map[string]interface{}{"show": false, "publicKey": pbk}
		if sni != "" {
			realitySettings["serverName"] = sni
		}
		if fp != "" {
			realitySettings["fingerprint"] = fp
		}
		if sid := q["sid"]; sid != "" {
			realitySettings["shortId"] = sid
		}
		if spx := q["spx"]; spx != "" {
			realitySettings["spiderX"] = spx
		}
		if pqv := q["pqv"]; pqv != "" {
			realitySettings["mldsa65Verify"] = pqv
		}
		ss["security"] = "reality"
		ss["realitySettings"] = realitySettings
	default:
		ss["security"] = "none"
	}
	host := q["host"]
	path := q["path"]
	switch normalizedNetwork {
	case "ws":
		wsSettings := map[string]interface{}{}
		if path != "" {
			wsSettings["path"] = path
		}
		if host != "" {
			wsSettings["headers"] = map[string]interface{}{"Host": host}
		}
		ss["wsSettings"] = wsSettings
	case "grpc":
		grpcSettings := map[string]interface{}{}
		serviceName := q["servicename"]
		if serviceName == "" {
			serviceName = path
		}
		if serviceName != "" {
			grpcSettings["serviceName"] = serviceName
		}
		if strings.ToLower(q["mode"]) == "multi" {
			grpcSettings["multiMode"] = true
		}
		if authority := q["authority"]; authority != "" {
			grpcSettings["authority"] = authority
		}
		ss["grpcSettings"] = grpcSettings
	case "httpupgrade":
		upSettings := map[string]interface{}{}
		if path != "" {
			upSettings["path"] = path
		}
		if host != "" {
			upSettings["host"] = host
		}
		ss["httpupgradeSettings"] = upSettings
	case "xhttp":
		xhttpSettings := map[string]interface{}{}
		if path != "" {
			xhttpSettings["path"] = path
		}
		if host != "" {
			xhttpSettings["host"] = host
		}
		if mode := strings.ToLower(q["mode"]); mode != "" {
			if !xhttpModes[mode] {
				return nil, fmt.Errorf("invalid XHTTP mode '%s' — supported: auto, packet-up, stream-up, stream-one", q["mode"])
			}
			xhttpSettings["mode"] = mode
		}
		if extra := q["extra"]; extra != "" {
			var extraObj map[string]interface{}
			if err := json.Unmarshal([]byte(extra), &extraObj); err != nil || extraObj == nil {
				return nil, fmt.Errorf("the XHTTP 'extra' parameter must be a valid JSON object")
			}
			xhttpSettings["extra"] = extraObj
		}
		ss["xhttpSettings"] = xhttpSettings
	}
	return ss, nil
}

func objectField(m map[string]interface{}, key string) (map[string]interface{}, bool) {
	v, ok := m[key]
	if !ok || v == nil {
		return nil, false
	}
	obj, isObj := v.(map[string]interface{})
	return obj, isObj
}

func validPortValue(v interface{}) bool {
	f, ok := v.(float64)
	return ok && f >= 1 && f <= 65535 && f == float64(int(f))
}

func firstEntry(settings map[string]interface{}, key string) (map[string]interface{}, error) {
	raw, ok := settings[key]
	if !ok {
		return nil, fmt.Errorf("outbound settings are missing '%s'", key)
	}
	list, ok := raw.([]interface{})
	if !ok || len(list) == 0 {
		return nil, fmt.Errorf("outbound '%s' must be a non-empty array", key)
	}
	entry, ok := list[0].(map[string]interface{})
	if !ok {
		return nil, fmt.Errorf("outbound '%s' entry is not a valid object", key)
	}
	return entry, nil
}

func nonEmptyString(m map[string]interface{}, key string) bool {
	s, _ := m[key].(string)
	return strings.TrimSpace(s) != ""
}

func validateOutbound(out map[string]interface{}) error {
	protocol, _ := out["protocol"].(string)
	protocol = strings.ToLower(protocol)
	settings, ok := out["settings"].(map[string]interface{})
	if !ok {
		return fmt.Errorf("proxy outbound has no 'settings' object")
	}
	var server map[string]interface{}
	var err error
	switch protocol {
	case "vless", "vmess":
		if _, hasVnext := settings["vnext"]; !hasVnext && protocol == "vless" {
			server = settings
			if !nonEmptyString(server, "id") {
				return fmt.Errorf("VLESS outbound is missing the user id (UUID)")
			}
			break
		}
		server, err = firstEntry(settings, "vnext")
		if err != nil {
			return err
		}
		users, _ := server["users"].([]interface{})
		if len(users) == 0 {
			return fmt.Errorf("%s outbound has no users — the user id (UUID) is missing", strings.ToUpper(protocol))
		}
		user, _ := users[0].(map[string]interface{})
		if user == nil || !nonEmptyString(user, "id") {
			return fmt.Errorf("%s outbound is missing the user id (UUID)", strings.ToUpper(protocol))
		}
	case "trojan":
		server, err = firstEntry(settings, "servers")
		if err != nil {
			return err
		}
		if !nonEmptyString(server, "password") {
			return fmt.Errorf("Trojan outbound is missing the password")
		}
	case "shadowsocks":
		server, err = firstEntry(settings, "servers")
		if err != nil {
			return err
		}
		if !nonEmptyString(server, "method") || !nonEmptyString(server, "password") {
			return fmt.Errorf("Shadowsocks outbound is missing the method or the password")
		}
	default:
		return fmt.Errorf("unsupported proxy protocol '%s' — supported: vless, vmess, trojan, shadowsocks", protocol)
	}
	if !nonEmptyString(server, "address") {
		return fmt.Errorf("outbound server address is missing")
	}
	if v, has := server["port"]; has && !validPortValue(v) {
		return fmt.Errorf("outbound server port is invalid — it must be a number between 1 and 65535")
	}
	if protocol == "shadowsocks" {
		return nil
	}
	ssRaw, has := out["streamSettings"]
	if !has || ssRaw == nil {
		return nil
	}
	ss, ok := ssRaw.(map[string]interface{})
	if !ok {
		return fmt.Errorf("'streamSettings' must be a JSON object")
	}
	return validateStreamSettings(ss)
}

func validateStreamSettings(ss map[string]interface{}) error {
	for _, key := range streamSettingsObjectKeys {
		if v, has := ss[key]; has && v != nil {
			if _, isObj := v.(map[string]interface{}); !isObj {
				return fmt.Errorf("streamSettings.%s must be a JSON object", key)
			}
		}
	}
	network := "tcp"
	if v, has := ss["network"]; has && v != nil {
		s, isStr := v.(string)
		if !isStr {
			return fmt.Errorf("streamSettings.network must be a text value")
		}
		if strings.TrimSpace(s) != "" {
			network = strings.ToLower(strings.TrimSpace(s))
		}
	}
	if removedTransports[network] {
		return removedTransportError(network)
	}
	if !coreNetworks[network] {
		return fmt.Errorf("unsupported transport '%s' in streamSettings.network", network)
	}
	security := ""
	if v, has := ss["security"]; has && v != nil {
		s, isStr := v.(string)
		if !isStr {
			return fmt.Errorf("streamSettings.security must be a text value")
		}
		security = strings.ToLower(strings.TrimSpace(s))
	}
	switch security {
	case "", "none", "tls":
	case "reality":
		if !realityNetworks[network] {
			return fmt.Errorf("REALITY cannot be combined with transport '%s' — it works with tcp, xhttp and grpc only", network)
		}
		reality, has := objectField(ss, "realitySettings")
		if !has {
			return fmt.Errorf("security is 'reality' but 'realitySettings' is missing")
		}
		if !nonEmptyString(reality, "publicKey") && !nonEmptyString(reality, "password") {
			return fmt.Errorf("realitySettings is missing the public key ('publicKey')")
		}
	case "xtls":
		return fmt.Errorf("security 'xtls' was removed from the Xray core — use 'tls' or 'reality' with the xtls-rprx-vision flow instead")
	default:
		return fmt.Errorf("unsupported security '%s' in streamSettings.security — supported: none, tls, reality", security)
	}
	for _, key := range []string{"xhttpSettings", "splithttpSettings"} {
		settings, has := objectField(ss, key)
		if !has {
			continue
		}
		if mode, isStr := settings["mode"].(string); isStr && mode != "" && !xhttpModes[mode] {
			return fmt.Errorf("invalid XHTTP mode '%s' in %s — supported: auto, packet-up, stream-up, stream-one", mode, key)
		}
		if extra, hasExtra := settings["extra"]; hasExtra && extra != nil {
			if _, isObj := extra.(map[string]interface{}); !isObj {
				return fmt.Errorf("%s.extra must be a JSON object", key)
			}
		}
	}
	return nil
}

func stripInsecureTLS(ss map[string]interface{}) {
	tlsSettings, ok := ss["tlsSettings"].(map[string]interface{})
	if !ok {
		return
	}
	if v, has := tlsSettings["allowInsecure"]; has {
		delete(tlsSettings, "allowInsecure")
		if b, isBool := v.(bool); isBool && b {
			recordConfigNote(allowInsecureNote)
		}
	}
}

func transportHost(ss map[string]interface{}) string {
	if ws, ok := ss["wsSettings"].(map[string]interface{}); ok {
		if headers, ok := ws["headers"].(map[string]interface{}); ok {
			for k, v := range headers {
				if strings.EqualFold(k, "host") {
					if s, _ := v.(string); s != "" {
						return s
					}
				}
			}
		}
		if s, _ := ws["host"].(string); s != "" {
			return s
		}
	}
	for _, key := range []string{"xhttpSettings", "splithttpSettings", "httpupgradeSettings"} {
		if settings, ok := ss[key].(map[string]interface{}); ok {
			if s, _ := settings["host"].(string); s != "" {
				return s
			}
		}
	}
	return ""
}

func summarizeCoreOutput(out string) string {
	var lines []string
	for _, line := range strings.Split(out, "\n") {
		line = strings.TrimSpace(line)
		if line == "" || strings.HasPrefix(line, "Xray ") || strings.HasPrefix(line, "A unified platform") {
			continue
		}
		lines = append(lines, line)
	}
	text := strings.Join(lines, " | ")
	if len(text) > 500 {
		text = text[:500] + "..."
	}
	return text
}

func runXrayConfigTest(cfgPath string) error {
	ctx, cancel := context.WithTimeout(context.Background(), xrayPreflightTimeout)
	defer cancel()
	cmd := exec.CommandContext(ctx, "./xray/xray", "run", "-test", "-c", cfgPath)
	out, err := cmd.CombinedOutput()
	if err == nil {
		return nil
	}
	var exitErr *exec.ExitError
	if errors.As(err, &exitErr) {
		summary := summarizeCoreOutput(string(out))
		if summary == "" {
			summary = err.Error()
		}
		return &coreRejectedError{detail: summary}
	}
	if ctx.Err() != nil {
		return fmt.Errorf("the Xray core did not finish checking the configuration within %v", xrayPreflightTimeout)
	}
	return fmt.Errorf("the Xray core could not be started for the configuration check: %v", err)
}

type coreRejectedError struct {
	detail string
}

func (e *coreRejectedError) Error() string {
	return e.detail
}

func PreflightXrayConfig(ports []int) ([]string, error) {
	resetConfigNotes()
	targets := ports
	if len(targets) == 0 {
		targets = []int{0}
	}
	for _, p := range targets {
		socksPort, err := findFreePort()
		if err != nil {
			return nil, err
		}
		cfgPath, _, err := createTempConfigWithIP(preflightPlaceholderIP, socksPort, p)
		if err != nil {
			return nil, fmt.Errorf("your configuration is invalid: %v", err)
		}
		testErr := runXrayConfigTest(cfgPath)
		os.Remove(cfgPath)
		if testErr != nil {
			var rejected *coreRejectedError
			if errors.As(testErr, &rejected) {
				where := ""
				if p != 0 {
					where = fmt.Sprintf(" for port %d", p)
				}
				msg := fmt.Sprintf("the Xray core rejected your configuration%s: %s", where, rejected.detail)
				if strings.Contains(rejected.detail, "without TLS") {
					msg += "\nThis Xray core refuses VLESS and Trojan connections without TLS or REALITY to public IP addresses, so non-TLS ports (for example 80, 8080, 8880, 2052, 2082, 2086, 2095) cannot be scanned with this configuration. Choose TLS ports (443, 2053, 2083, 2087, 2096, 8443) or use a configuration that has TLS enabled."
				}
				return nil, errors.New(msg)
			}
			return nil, testErr
		}
	}
	return currentConfigNotes(), nil
}