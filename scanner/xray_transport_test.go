package scanner

import (
	"encoding/base64"
	"encoding/json"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
)

const testUUID = "11111111-2222-3333-4444-555555555555"

func linkOutbound(t *testing.T, raw string, override int) map[string]interface{} {
	t.Helper()
	out, err := buildOutboundFromURL(raw, "198.51.100.7", override)
	if err != nil {
		t.Fatalf("unexpected error for %q: %v", raw, err)
	}
	return out
}

func streamOf(t *testing.T, out map[string]interface{}) map[string]interface{} {
	t.Helper()
	ss, ok := out["streamSettings"].(map[string]interface{})
	if !ok {
		t.Fatalf("outbound has no streamSettings: %v", out)
	}
	return ss
}

func sub(t *testing.T, m map[string]interface{}, key string) map[string]interface{} {
	t.Helper()
	v, ok := m[key].(map[string]interface{})
	if !ok {
		t.Fatalf("missing object %q in %v", key, m)
	}
	return v
}

func vlessUser(t *testing.T, out map[string]interface{}) map[string]interface{} {
	t.Helper()
	vnext := sub(t, out, "settings")["vnext"].([]interface{})[0].(map[string]interface{})
	return vnext["users"].([]interface{})[0].(map[string]interface{})
}

func vlessServer(t *testing.T, out map[string]interface{}) map[string]interface{} {
	t.Helper()
	return sub(t, out, "settings")["vnext"].([]interface{})[0].(map[string]interface{})
}

func linkError(t *testing.T, raw string, want string) {
	t.Helper()
	_, err := buildOutboundFromURL(raw, "198.51.100.7", 0)
	if err == nil {
		t.Fatalf("expected an error for %q", raw)
	}
	if !strings.Contains(err.Error(), want) {
		t.Fatalf("error %q does not contain %q", err.Error(), want)
	}
}

const wsLink = "vless://" + testUUID + "@srv.test:443?encryption=none&security=tls&type=ws&host=cdn.test&path=%2F%3Fed%3D2560&sni=cdn.test&fp=chrome&alpn=http%2F1.1#Test"
const xhttpLink = "vless://" + testUUID + "@srv.test:443?encryption=none&security=tls&type=xhttp&host=cdn.test&path=%2F&mode=stream-one&sni=cdn.test&fp=chrome&alpn=h2#Test"

func TestURLWebSocketRegression(t *testing.T) {
	out := linkOutbound(t, wsLink, 0)
	ss := streamOf(t, out)
	if ss["network"] != "ws" || ss["security"] != "tls" {
		t.Fatalf("unexpected stream: %v", ss)
	}
	ws := sub(t, ss, "wsSettings")
	if ws["path"] != "/?ed=2560" {
		t.Fatalf("path = %v", ws["path"])
	}
	if sub(t, ws, "headers")["Host"] != "cdn.test" {
		t.Fatalf("host header = %v", ws["headers"])
	}
	tls := sub(t, ss, "tlsSettings")
	if tls["serverName"] != "cdn.test" || tls["fingerprint"] != "chrome" {
		t.Fatalf("tls = %v", tls)
	}
	if !reflect.DeepEqual(tls["alpn"], []interface{}{"http/1.1"}) {
		t.Fatalf("alpn = %v", tls["alpn"])
	}
	if vlessServer(t, out)["address"] != "198.51.100.7" {
		t.Fatalf("scan IP was not applied")
	}
}

func TestURLXHTTPStreamOne(t *testing.T) {
	out := linkOutbound(t, xhttpLink, 0)
	ss := streamOf(t, out)
	if ss["network"] != "xhttp" {
		t.Fatalf("network = %v", ss["network"])
	}
	x := sub(t, ss, "xhttpSettings")
	if x["host"] != "cdn.test" || x["path"] != "/" || x["mode"] != "stream-one" {
		t.Fatalf("xhttpSettings = %v", x)
	}
	tls := sub(t, ss, "tlsSettings")
	if tls["serverName"] != "cdn.test" || tls["fingerprint"] != "chrome" {
		t.Fatalf("tls = %v", tls)
	}
	if !reflect.DeepEqual(tls["alpn"], []interface{}{"h2"}) {
		t.Fatalf("alpn = %v", tls["alpn"])
	}
	user := vlessUser(t, out)
	if user["id"] != testUUID || user["encryption"] != "none" {
		t.Fatalf("user = %v", user)
	}
	if _, has := ss["splithttpSettings"]; has {
		t.Fatalf("unexpected legacy settings in %v", ss)
	}
}

func TestURLXHTTPModes(t *testing.T) {
	for _, mode := range []string{"auto", "packet-up", "stream-up", "stream-one", "STREAM-UP"} {
		raw := "vless://" + testUUID + "@srv.test:443?type=xhttp&security=tls&sni=cdn.test&host=cdn.test&path=%2Fp&mode=" + mode
		x := sub(t, streamOf(t, linkOutbound(t, raw, 0)), "xhttpSettings")
		if x["mode"] != strings.ToLower(mode) {
			t.Fatalf("mode %s -> %v", mode, x["mode"])
		}
	}
	noMode := "vless://" + testUUID + "@srv.test:443?type=xhttp&security=tls&sni=cdn.test&path=%2Fp"
	if _, has := sub(t, streamOf(t, linkOutbound(t, noMode, 0)), "xhttpSettings")["mode"]; has {
		t.Fatalf("mode must be left to the core default when absent")
	}
	linkError(t, "vless://"+testUUID+"@srv.test:443?type=xhttp&mode=bogus", "invalid XHTTP mode")
}

func TestURLXHTTPExtra(t *testing.T) {
	raw := "vless://" + testUUID + "@srv.test:443?type=xhttp&security=tls&sni=cdn.test&extra=%7B%22xPaddingBytes%22%3A%22100-1000%22%7D"
	x := sub(t, streamOf(t, linkOutbound(t, raw, 0)), "xhttpSettings")
	extra := sub(t, x, "extra")
	if extra["xPaddingBytes"] != "100-1000" {
		t.Fatalf("extra = %v", extra)
	}
	linkError(t, "vless://"+testUUID+"@srv.test:443?type=xhttp&extra=notjson", "'extra'")
}

func TestURLLegacySplitHTTPMapsToXHTTP(t *testing.T) {
	raw := "vless://" + testUUID + "@srv.test:443?type=splithttp&security=tls&sni=cdn.test&host=cdn.test&path=%2Fs"
	ss := streamOf(t, linkOutbound(t, raw, 0))
	if ss["network"] != "xhttp" {
		t.Fatalf("network = %v", ss["network"])
	}
	x := sub(t, ss, "xhttpSettings")
	if x["host"] != "cdn.test" || x["path"] != "/s" {
		t.Fatalf("xhttpSettings = %v", x)
	}
}

func TestURLPathDecodedExactlyOnce(t *testing.T) {
	raw := "vless://" + testUUID + "@srv.test:443?type=ws&security=tls&sni=a.test&path=%2Fa%252Fb%2Bc%3Fed%3D1"
	ws := sub(t, streamOf(t, linkOutbound(t, raw, 0)), "wsSettings")
	if ws["path"] != "/a%2Fb+c?ed=1" {
		t.Fatalf("path = %q", ws["path"])
	}
}

func TestURLUnusualNamesAndKeyCase(t *testing.T) {
	names := []string{
		"#Test", "#%F0%9F%87%AE%F0%9F%87%B7 ایران | xhttp ws grpc", "#%zz-broken", "#a#b#c",
		"#💥 type=ws&security=none", "#", "#HTTP/2 H2 QUIC",
	}
	for _, name := range names {
		raw := "vless://" + testUUID + "@srv.test:443?Type=XHTTP&SECURITY=TLS&Host=cdn.test&PATH=%2F&Mode=stream-one&SNI=cdn.test&FP=chrome&ALPN=h2" + name
		out := linkOutbound(t, raw, 0)
		ss := streamOf(t, out)
		if ss["network"] != "xhttp" || sub(t, ss, "xhttpSettings")["mode"] != "stream-one" {
			t.Fatalf("name %q changed the result: %v", name, ss)
		}
	}
}

func TestURLHostAndSNIStaySeparate(t *testing.T) {
	raw := "vless://" + testUUID + "@srv.test:443?type=ws&security=tls&host=host.test&sni=sni.test&path=%2F"
	ss := streamOf(t, linkOutbound(t, raw, 0))
	if sub(t, ss, "tlsSettings")["serverName"] != "sni.test" {
		t.Fatalf("sni lost: %v", ss)
	}
	if sub(t, sub(t, ss, "wsSettings"), "headers")["Host"] != "host.test" {
		t.Fatalf("host lost: %v", ss)
	}
	peer := "vless://" + testUUID + "@srv.test:443?type=ws&security=tls&peer=peer.test&path=%2F"
	if sub(t, streamOf(t, linkOutbound(t, peer, 0)), "tlsSettings")["serverName"] != "peer.test" {
		t.Fatalf("peer fallback failed")
	}
}

func TestURLInvalidInputs(t *testing.T) {
	cases := []struct{ raw, want string }{
		{"vless://" + testUUID + "@srv.test:443?type=h2&security=tls&sni=a.test", "removed from the Xray core"},
		{"vless://" + testUUID + "@srv.test:443?type=http&security=tls", "removed from the Xray core"},
		{"vless://" + testUUID + "@srv.test:443?type=quic", "'quic' was removed"},
		{"vless://" + testUUID + "@srv.test:443?type=kcp", "not supported in share links"},
		{"vless://" + testUUID + "@srv.test:443?security=xtls", "'xtls' was removed"},
		{"vless://" + testUUID + "@srv.test:443?security=weird", "not supported"},
		{"vless://" + testUUID + "@srv.test:443?security=reality&sni=a.test", "public key"},
		{"vless://" + testUUID + "@srv.test:443?security=reality&type=ws&pbk=abc", "REALITY cannot be combined"},
		{"vless://@srv.test:443?security=tls", "missing UUID"},
		{"vless://" + testUUID + "@:443?security=tls", "missing server address"},
		{"vless://" + testUUID + "@srv.test:70000?security=tls", "invalid server port"},
		{"vless://" + testUUID + "@srv.test:0?security=tls", "invalid server port"},
		{"vless://" + testUUID + "@srv.test:443?path=%zz", "percent-encoded"},
		{"trojan://@srv.test:443", "missing password"},
	}
	for _, c := range cases {
		linkError(t, c.raw, c.want)
	}
}

func TestURLRealityKeepsRequiredSettings(t *testing.T) {
	raw := "vless://" + testUUID + "@srv.test:443?security=reality&type=tcp&flow=xtls-rprx-vision&pbk=PUBKEY&sid=ab12&spx=%2Fx&sni=www.site.test&fp=chrome"
	out := linkOutbound(t, raw, 0)
	ss := streamOf(t, out)
	r := sub(t, ss, "realitySettings")
	if r["publicKey"] != "PUBKEY" || r["shortId"] != "ab12" || r["spiderX"] != "/x" || r["serverName"] != "www.site.test" || r["fingerprint"] != "chrome" {
		t.Fatalf("reality = %v", r)
	}
	if vlessUser(t, out)["flow"] != "xtls-rprx-vision" {
		t.Fatalf("flow lost")
	}
}

func TestURLRealityXHTTP(t *testing.T) {
	raw := "vless://" + testUUID + "@srv.test:443?security=reality&type=xhttp&mode=auto&path=%2Fr&pbk=PUBKEY&sni=www.site.test&fp=chrome"
	ss := streamOf(t, linkOutbound(t, raw, 0))
	if ss["network"] != "xhttp" || sub(t, ss, "xhttpSettings")["path"] != "/r" {
		t.Fatalf("stream = %v", ss)
	}
}

func TestURLGRPC(t *testing.T) {
	raw := "vless://" + testUUID + "@srv.test:443?type=grpc&security=tls&sni=a.test&serviceName=svc&mode=multi&authority=auth.test"
	g := sub(t, streamOf(t, linkOutbound(t, raw, 0)), "grpcSettings")
	if g["serviceName"] != "svc" || g["multiMode"] != true || g["authority"] != "auth.test" {
		t.Fatalf("grpc = %v", g)
	}
	legacy := "vless://" + testUUID + "@srv.test:443?type=grpc&security=tls&sni=a.test&path=legacy"
	if sub(t, streamOf(t, linkOutbound(t, legacy, 0)), "grpcSettings")["serviceName"] != "legacy" {
		t.Fatalf("path fallback for serviceName failed")
	}
}

func TestURLHTTPUpgradeAndTCP(t *testing.T) {
	up := "vless://" + testUUID + "@srv.test:80?type=httpupgrade&host=h.test&path=%2Fu"
	ss := streamOf(t, linkOutbound(t, up, 0))
	h := sub(t, ss, "httpupgradeSettings")
	if ss["network"] != "httpupgrade" || ss["security"] != "none" || h["host"] != "h.test" || h["path"] != "/u" {
		t.Fatalf("httpupgrade = %v", ss)
	}
	tcp := streamOf(t, linkOutbound(t, "vless://"+testUUID+"@srv.test:443?security=tls&sni=a.test", 0))
	if tcp["network"] != "tcp" {
		t.Fatalf("tcp default = %v", tcp)
	}
}

func TestURLAllowInsecureNotEmitted(t *testing.T) {
	resetConfigNotes()
	raw := "vless://" + testUUID + "@srv.test:443?type=ws&security=tls&sni=a.test&allowInsecure=1"
	tls := sub(t, streamOf(t, linkOutbound(t, raw, 0)), "tlsSettings")
	if _, has := tls["allowInsecure"]; has {
		t.Fatalf("allowInsecure must not be emitted: %v", tls)
	}
	if len(currentConfigNotes()) != 1 {
		t.Fatalf("expected one note, got %v", currentConfigNotes())
	}
}

func TestURLPinnedCertAndECHParams(t *testing.T) {
	raw := "vless://" + testUUID + "@srv.test:443?type=ws&security=tls&sni=a.test&pcs=ab&vcn=a.test&ech=cfg"
	tls := sub(t, streamOf(t, linkOutbound(t, raw, 0)), "tlsSettings")
	if tls["pinnedPeerCertSha256"] != "ab" || tls["verifyPeerCertByName"] != "a.test" || tls["echConfigList"] != "cfg" {
		t.Fatalf("tls = %v", tls)
	}
}

func TestURLPortOverrideAndFlow(t *testing.T) {
	raw := "vless://" + testUUID + "@srv.test:443?type=ws&security=tls&sni=a.test&flow=xtls-rprx-vision&path=%2F&host=a.test"
	out := linkOutbound(t, raw, 8080)
	ss := streamOf(t, out)
	if ss["security"] != "none" {
		t.Fatalf("security = %v", ss["security"])
	}
	if _, has := vlessUser(t, out)["flow"]; has {
		t.Fatalf("flow must be cleared without TLS")
	}
	if vlessServer(t, out)["port"] != float64(8080) {
		t.Fatalf("port override missing")
	}
	back := linkOutbound(t, strings.Replace(raw, "security=tls", "security=none", 1), 2053)
	if streamOf(t, back)["security"] != "tls" {
		t.Fatalf("expected security to follow TLS port")
	}
}

func TestURLVMessTrojanShadowsocksCompatibility(t *testing.T) {
	vm := map[string]string{"v": "2", "ps": "n", "add": "srv.test", "port": "443", "id": testUUID, "aid": "0", "scy": "auto", "net": "ws", "host": "h.test", "path": "/w", "tls": "tls", "sni": "h.test", "alpn": "http/1.1", "fp": "chrome"}
	data, _ := json.Marshal(vm)
	out := linkOutbound(t, "vmess://"+base64.StdEncoding.EncodeToString(data)+"#%zz", 0)
	ss := streamOf(t, out)
	if out["protocol"] != "vmess" || ss["network"] != "ws" || sub(t, ss, "tlsSettings")["serverName"] != "h.test" {
		t.Fatalf("vmess = %v", out)
	}
	tr := linkOutbound(t, "trojan://secretpass@srv.test:443?sni=a.test#Name", 0)
	if streamOf(t, tr)["security"] != "tls" {
		t.Fatalf("trojan must default to tls")
	}
	srv := sub(t, tr, "settings")["servers"].([]interface{})[0].(map[string]interface{})
	if srv["password"] != "secretpass" || srv["address"] != "198.51.100.7" {
		t.Fatalf("trojan server = %v", srv)
	}
	userinfo := base64.RawURLEncoding.EncodeToString([]byte("aes-256-gcm:pw123"))
	ssOut := linkOutbound(t, "ss://"+userinfo+"@srv.test:8388#Name", 0)
	s := sub(t, ssOut, "settings")["servers"].([]interface{})[0].(map[string]interface{})
	if ssOut["protocol"] != "shadowsocks" || s["method"] != "aes-256-gcm" || s["password"] != "pw123" || s["port"] != float64(8388) {
		t.Fatalf("shadowsocks = %v", ssOut)
	}
	vmBad := map[string]string{"add": "srv.test", "port": "443", "id": testUUID, "net": "h2"}
	data, _ = json.Marshal(vmBad)
	linkError(t, "vmess://"+base64.StdEncoding.EncodeToString(data), "removed from the Xray core")
}

func TestValidateURLConfigUsesFullValidation(t *testing.T) {
	if err := validateURLConfig(xhttpLink); err != nil {
		t.Fatalf("valid xhttp link rejected: %v", err)
	}
	if err := validateURLConfig("vless://" + testUUID + "@srv.test:443?type=xhttp&mode=bad"); err == nil {
		t.Fatalf("invalid mode accepted")
	}
	if err := validateURLConfig("vless://" + testUUID + "@srv.test:443?type=h2"); err == nil {
		t.Fatalf("removed transport accepted")
	}
}

func jsonConfigWith(stream string, extra string) string {
	return fmt.Sprintf(`{
  "remarks": "🔥 غیر معمول | test \"quoted\" #1",
  "log": {"loglevel": "debug"},
  "dns": {"servers": ["1.1.1.1"]},
  "policy": {"levels": {"0": {"uplinkOnly": 0}}},
  "meta": {"anything": [1, 2, 3]},
  "inbounds": [
    {"tag": "in-ü", "port": 10808, "listen": "0.0.0.0", "protocol": "socks", "settings": {"udp": true}},
    {"tag": "http-in", "port": 10809, "protocol": "http"}
  ],
  "outbounds": [
    {
      "tag": "پروکسی ✨ #1",
      "protocol": "vless",
      "settings": {"vnext": [{"address": "orig.test", "port": 443, "users": [{"id": "%s", "encryption": "none"%s}]}]},
      "streamSettings": %s,
      "mux": {"enabled": false}
    },
    {"tag": "direct", "protocol": "freedom"},
    {"tag": "block", "protocol": "blackhole"}
  ],
  "routing": {"rules": []}
}`, testUUID, extra, stream)
}

const xhttpJSONStream = `{
  "network": "xhttp",
  "security": "tls",
  "tlsSettings": {"serverName": "cdn.test", "fingerprint": "chrome", "alpn": ["h2"], "allowInsecure": false},
  "xhttpSettings": {"host": "cdn.test", "path": "/x", "mode": "stream-one", "extra": {"xPaddingBytes": "100-1000"}},
  "sockopt": {"tcpFastOpen": true},
  "unknownField": {"drop": "me"}
}`

func buildFromJSON(t *testing.T, content string, ip string, override int) map[string]interface{} {
	t.Helper()
	path, info, err := createTempConfigFromContent(content, false, ip, 19999, override)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	defer os.Remove(path)
	if info.Port != 19999 {
		t.Fatalf("socks info = %+v", info)
	}
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	var cfg map[string]interface{}
	if err := json.Unmarshal(data, &cfg); err != nil {
		t.Fatal(err)
	}
	return cfg
}

func proxyOf(t *testing.T, cfg map[string]interface{}) map[string]interface{} {
	t.Helper()
	outs := cfg["outbounds"].([]interface{})
	proxy := outs[0].(map[string]interface{})
	if proxy["tag"] != "proxy" {
		t.Fatalf("first outbound is not the proxy: %v", proxy)
	}
	return proxy
}

func TestJSONXHTTPPreserved(t *testing.T) {
	cfg := buildFromJSON(t, jsonConfigWith(xhttpJSONStream, ""), "198.51.100.9", 0)
	proxy := proxyOf(t, cfg)
	ss := streamOf(t, proxy)
	if ss["network"] != "xhttp" || ss["security"] != "tls" {
		t.Fatalf("stream = %v", ss)
	}
	x := sub(t, ss, "xhttpSettings")
	if x["host"] != "cdn.test" || x["path"] != "/x" || x["mode"] != "stream-one" {
		t.Fatalf("xhttpSettings = %v", x)
	}
	if sub(t, x, "extra")["xPaddingBytes"] != "100-1000" {
		t.Fatalf("extra lost: %v", x)
	}
	tls := sub(t, ss, "tlsSettings")
	if tls["serverName"] != "cdn.test" || tls["fingerprint"] != "chrome" || !reflect.DeepEqual(tls["alpn"], []interface{}{"h2"}) {
		t.Fatalf("tls = %v", tls)
	}
	if _, has := ss["unknownField"]; has {
		t.Fatalf("unknown stream field must not be copied")
	}
	if _, has := ss["sockopt"]; !has {
		t.Fatalf("sockopt must be kept")
	}
	server := vlessServer(t, proxy)
	if server["address"] != "198.51.100.9" || server["port"] != float64(443) {
		t.Fatalf("server = %v", server)
	}
	if vlessUser(t, proxy)["id"] != testUUID {
		t.Fatalf("uuid lost")
	}
}

func TestJSONSplitHTTPSettingsPreserved(t *testing.T) {
	stream := `{"network": "splithttp", "security": "tls", "tlsSettings": {"serverName": "cdn.test"}, "splithttpSettings": {"host": "cdn.test", "path": "/legacy", "mode": "packet-up"}}`
	ss := streamOf(t, proxyOf(t, buildFromJSON(t, jsonConfigWith(stream, ""), "198.51.100.9", 0)))
	s := sub(t, ss, "splithttpSettings")
	if ss["network"] != "splithttp" || s["path"] != "/legacy" || s["mode"] != "packet-up" {
		t.Fatalf("stream = %v", ss)
	}
}

func TestJSONHostAndSNIPreservedOnIPReplacement(t *testing.T) {
	stream := `{"network": "ws", "security": "tls", "tlsSettings": {"serverName": "sni.test", "alpn": ["http/1.1"]}, "wsSettings": {"path": "/?ed=2560", "headers": {"Host": "host.test"}}}`
	proxy := proxyOf(t, buildFromJSON(t, jsonConfigWith(stream, ""), "198.51.100.77", 2053))
	ss := streamOf(t, proxy)
	if sub(t, ss, "tlsSettings")["serverName"] != "sni.test" {
		t.Fatalf("sni changed: %v", ss)
	}
	ws := sub(t, ss, "wsSettings")
	if sub(t, ws, "headers")["Host"] != "host.test" || ws["path"] != "/?ed=2560" {
		t.Fatalf("ws = %v", ws)
	}
	server := vlessServer(t, proxy)
	if server["address"] != "198.51.100.77" || server["port"] != float64(2053) {
		t.Fatalf("server = %v", server)
	}
}

func TestJSONUnusualMetadataIgnored(t *testing.T) {
	cfg := buildFromJSON(t, jsonConfigWith(xhttpJSONStream, ""), "198.51.100.9", 0)
	for _, key := range []string{"remarks", "dns", "policy", "meta"} {
		if _, has := cfg[key]; has {
			t.Fatalf("metadata %q leaked into the generated config", key)
		}
	}
	inbounds := cfg["inbounds"].([]interface{})
	if len(inbounds) != 1 {
		t.Fatalf("inbounds = %v", inbounds)
	}
	in := inbounds[0].(map[string]interface{})
	if in["port"] != float64(19999) || in["protocol"] != "socks" {
		t.Fatalf("inbound = %v", in)
	}
}

func TestJSONFlatVLESSForm(t *testing.T) {
	content := fmt.Sprintf(`{"inbounds":[{"port":1080,"protocol":"socks"}],"outbounds":[{"protocol":"vless","settings":{"address":"orig.test","port":443,"id":"%s","encryption":"none","flow":"xtls-rprx-vision"},"streamSettings":{"network":"xhttp","security":"tls","tlsSettings":{"serverName":"cdn.test"},"xhttpSettings":{"path":"/"}}}]}`, testUUID)
	proxy := proxyOf(t, buildFromJSON(t, content, "198.51.100.3", 8080))
	settings := sub(t, proxy, "settings")
	if settings["address"] != "198.51.100.3" || settings["port"] != float64(8080) {
		t.Fatalf("settings = %v", settings)
	}
	if _, has := settings["flow"]; has {
		t.Fatalf("flow must be cleared on non-TLS port")
	}
}

func TestJSONAllowInsecureTrueIsRemoved(t *testing.T) {
	resetConfigNotes()
	stream := `{"network": "ws", "security": "tls", "tlsSettings": {"serverName": "sni.test", "allowInsecure": true, "alpn": ["h2"]}, "wsSettings": {"path": "/"}}`
	ss := streamOf(t, proxyOf(t, buildFromJSON(t, jsonConfigWith(stream, ""), "198.51.100.9", 0)))
	tls := sub(t, ss, "tlsSettings")
	if _, has := tls["allowInsecure"]; has {
		t.Fatalf("allowInsecure must be removed: %v", tls)
	}
	if tls["serverName"] != "sni.test" || !reflect.DeepEqual(tls["alpn"], []interface{}{"h2"}) {
		t.Fatalf("other TLS settings must be kept: %v", tls)
	}
	if len(currentConfigNotes()) != 1 {
		t.Fatalf("notes = %v", currentConfigNotes())
	}
}

func TestJSONPortSwitchToTLSUsesTransportHost(t *testing.T) {
	stream := `{"network": "ws", "security": "none", "wsSettings": {"path": "/", "headers": {"Host": "host.test"}}}`
	ss := streamOf(t, proxyOf(t, buildFromJSON(t, jsonConfigWith(stream, ""), "198.51.100.9", 443)))
	tls := sub(t, ss, "tlsSettings")
	if ss["security"] != "tls" || tls["serverName"] != "host.test" {
		t.Fatalf("stream = %v", ss)
	}
	if _, has := tls["allowInsecure"]; has {
		t.Fatalf("allowInsecure must not be generated")
	}
}

func TestJSONRegressionTransports(t *testing.T) {
	cases := map[string]string{
		"grpc":        `{"network": "grpc", "security": "tls", "tlsSettings": {"serverName": "a.test"}, "grpcSettings": {"serviceName": "svc", "multiMode": true}}`,
		"httpupgrade": `{"network": "httpupgrade", "security": "none", "httpupgradeSettings": {"host": "h.test", "path": "/u"}}`,
		"tcp":         `{"network": "tcp", "security": "tls", "tlsSettings": {"serverName": "a.test"}, "tcpSettings": {"header": {"type": "none"}}}`,
		"raw":         `{"network": "raw", "security": "none", "rawSettings": {"header": {"type": "none"}}}`,
		"reality":     `{"network": "tcp", "security": "reality", "realitySettings": {"serverName": "w.test", "publicKey": "PK", "shortId": "ab", "fingerprint": "chrome", "spiderX": "/"}}`,
		"finalmask":   `{"network": "tcp", "security": "none", "finalmask": {"tcp": []}}`,
	}
	keys := map[string]string{"grpc": "grpcSettings", "httpupgrade": "httpupgradeSettings", "tcp": "tcpSettings", "raw": "rawSettings", "reality": "realitySettings", "finalmask": "finalmask"}
	for name, stream := range cases {
		flow := ""
		port := 0
		if name == "reality" {
			flow = `, "flow": "xtls-rprx-vision"`
		}
		ss := streamOf(t, proxyOf(t, buildFromJSON(t, jsonConfigWith(stream, flow), "198.51.100.9", port)))
		if _, has := ss[keys[name]]; !has {
			t.Fatalf("%s: %s lost: %v", name, keys[name], ss)
		}
	}
}

func TestJSONErrors(t *testing.T) {
	cases := []struct{ name, content, want string }{
		{"invalid json", `{"inbounds": [`, "invalid JSON"},
		{"h2 removed", jsonConfigWith(`{"network": "h2", "security": "tls", "httpSettings": {"path": "/"}}`, ""), "removed from the Xray core"},
		{"http removed", jsonConfigWith(`{"network": "http"}`, ""), "removed from the Xray core"},
		{"unknown network", jsonConfigWith(`{"network": "carrierpigeon"}`, ""), "unsupported transport"},
		{"unknown security", jsonConfigWith(`{"network": "tcp", "security": "magic"}`, ""), "unsupported security"},
		{"xtls security", jsonConfigWith(`{"network": "tcp", "security": "xtls"}`, ""), "'xtls' was removed"},
		{"reality without settings", jsonConfigWith(`{"network": "tcp", "security": "reality"}`, ""), "'realitySettings' is missing"},
		{"reality without key", jsonConfigWith(`{"network": "tcp", "security": "reality", "realitySettings": {"serverName": "a.test"}}`, ""), "public key"},
		{"reality on ws", jsonConfigWith(`{"network": "ws", "security": "reality", "realitySettings": {"publicKey": "x"}}`, ""), "REALITY cannot be combined"},
		{"bad xhttp mode", jsonConfigWith(`{"network": "xhttp", "xhttpSettings": {"mode": "turbo"}}`, ""), "invalid XHTTP mode"},
		{"settings not object", jsonConfigWith(`{"network": "ws", "wsSettings": "oops"}`, ""), "must be a JSON object"},
		{"streamSettings not object", jsonConfigWith(`"tcp"`, ""), "'streamSettings' must be a JSON object"},
		{"missing uuid", strings.Replace(jsonConfigWith(`{"network":"tcp"}`, ""), testUUID, "", 1), "user id"},
	}
	for _, c := range cases {
		_, _, err := createTempConfigFromContent(c.content, false, "198.51.100.9", 19999, 0)
		if err == nil || !strings.Contains(err.Error(), c.want) {
			t.Fatalf("%s: error = %v, want substring %q", c.name, err, c.want)
		}
	}
	noVnext := `{"inbounds":[{"port":1,"protocol":"socks"}],"outbounds":[{"protocol":"vless","settings":{}}]}`
	if _, _, err := createTempConfigFromContent(noVnext, false, "198.51.100.9", 19999, 0); err == nil || !strings.Contains(err.Error(), "vnext") {
		t.Fatalf("missing vnext error = %v", err)
	}
	noOutbound := `{"inbounds":[{"port":1,"protocol":"socks"}],"outbounds":[{"protocol":"freedom"}]}`
	if _, _, err := createTempConfigFromContent(noOutbound, false, "198.51.100.9", 19999, 0); err == nil {
		t.Fatalf("freedom-only config accepted")
	}
}

func TestValidateJSONConfigUsesFullValidation(t *testing.T) {
	if err := validateJSONConfig(jsonConfigWith(xhttpJSONStream, "")); err != nil {
		t.Fatalf("valid xhttp JSON rejected: %v", err)
	}
	if err := validateJSONConfig(jsonConfigWith(`{"network": "xhttp", "xhttpSettings": {"mode": "turbo"}}`, "")); err == nil {
		t.Fatalf("invalid mode accepted")
	}
	if err := validateJSONConfig(jsonConfigWith(`{"network": "h2"}`, "")); err == nil {
		t.Fatalf("removed transport accepted")
	}
}

func coreBinary(t *testing.T) string {
	t.Helper()
	candidates := []string{os.Getenv("XRAY_TEST_BIN"), "../xray/xray", "./xray/xray"}
	for _, c := range candidates {
		if c == "" {
			continue
		}
		if abs, err := filepath.Abs(c); err == nil {
			if fi, err := os.Stat(abs); err == nil && !fi.IsDir() {
				return abs
			}
		}
	}
	t.Skip("Xray core binary not available (set XRAY_TEST_BIN)")
	return ""
}

func plainPublicVLESSOrTrojan(t *testing.T, cfgPath string) bool {
	t.Helper()
	data, err := os.ReadFile(cfgPath)
	if err != nil {
		t.Fatal(err)
	}
	var cfg map[string]interface{}
	if err := json.Unmarshal(data, &cfg); err != nil {
		t.Fatal(err)
	}
	proxy := cfg["outbounds"].([]interface{})[0].(map[string]interface{})
	protocol, _ := proxy["protocol"].(string)
	if protocol != "vless" && protocol != "trojan" {
		return false
	}
	ss, _ := proxy["streamSettings"].(map[string]interface{})
	security, _ := ss["security"].(string)
	return security == "" || security == "none"
}

func coreAccepts(t *testing.T, bin string, cfgPath string) string {
	t.Helper()
	out, err := exec.Command(bin, "run", "-test", "-c", cfgPath).CombinedOutput()
	if plainPublicVLESSOrTrojan(t, cfgPath) {
		if err == nil || !strings.Contains(string(out), "without TLS") {
			t.Fatalf("expected the core to refuse plain VLESS/Trojan on a public IP for %s, got err=%v\n%s", cfgPath, err, out)
		}
		return string(out)
	}
	if err != nil {
		t.Fatalf("core rejected %s: %v\n%s", cfgPath, err, out)
	}
	return string(out)
}

func TestCoreAcceptsGeneratedConfigs(t *testing.T) {
	bin := coreBinary(t)
	links := []string{
		wsLink, xhttpLink,
		"vless://" + testUUID + "@srv.test:443?type=xhttp&security=tls&sni=cdn.test&host=cdn.test&path=%2F&mode=packet-up&alpn=h2,http/1.1&fp=chrome",
		"vless://" + testUUID + "@srv.test:443?type=xhttp&security=tls&sni=cdn.test&mode=stream-up&extra=%7B%22xPaddingBytes%22%3A%22100-1000%22%7D",
		"vless://" + testUUID + "@srv.test:443?type=splithttp&security=tls&sni=cdn.test&path=%2Fs",
		"vless://" + testUUID + "@srv.test:443?type=grpc&security=tls&sni=cdn.test&serviceName=svc",
		"vless://" + testUUID + "@srv.test:80?type=httpupgrade&host=h.test&path=%2Fu",
		"vless://" + testUUID + "@srv.test:443?security=tls&sni=cdn.test&flow=xtls-rprx-vision&fp=chrome",
		"vless://" + testUUID + "@srv.test:443?type=ws&security=tls&sni=cdn.test&allowInsecure=1&host=cdn.test",
		"trojan://secretpass@srv.test:443?type=ws&sni=cdn.test&path=%2Ft",
		"vless://" + testUUID + "@srv.test:443?security=reality&type=tcp&flow=xtls-rprx-vision&pbk=" + strings.Repeat("A", 43) + "&sid=ab12&sni=www.site.test&fp=chrome",
		"vless://" + testUUID + "@srv.test:443?security=reality&type=xhttp&mode=auto&path=%2Fr&pbk=" + strings.Repeat("A", 43) + "&sni=www.site.test&fp=chrome",
	}
	vm := map[string]string{"v": "2", "add": "srv.test", "port": "443", "id": testUUID, "aid": "0", "scy": "auto", "net": "ws", "host": "h.test", "path": "/w", "tls": "tls", "sni": "h.test"}
	data, _ := json.Marshal(vm)
	links = append(links, "vmess://"+base64.StdEncoding.EncodeToString(data))
	links = append(links, "ss://"+base64.RawURLEncoding.EncodeToString([]byte("aes-256-gcm:pw123"))+"@srv.test:8388")
	for _, override := range []int{0, 2053, 8080} {
		for _, link := range links {
			path, _, err := buildConfigFromURL(link, preflightPlaceholderIP, 19998, override)
			if err != nil {
				t.Fatalf("build %q (override %d): %v", link, override, err)
			}
			coreAccepts(t, bin, path)
			os.Remove(path)
		}
	}
	jsons := []string{
		jsonConfigWith(xhttpJSONStream, ""),
		jsonConfigWith(`{"network": "splithttp", "security": "tls", "tlsSettings": {"serverName": "cdn.test"}, "splithttpSettings": {"path": "/legacy", "mode": "packet-up"}}`, ""),
		jsonConfigWith(`{"network": "ws", "security": "tls", "tlsSettings": {"serverName": "a.test", "allowInsecure": true}, "wsSettings": {"path": "/"}}`, ""),
		jsonConfigWith(`{"network": "ws", "security": "none", "wsSettings": {"path": "/", "headers": {"Host": "h.test"}}}`, ""),
		jsonConfigWith(`{"network": "raw", "security": "none"}`, ""),
	}
	for _, override := range []int{0, 443, 8080} {
		for _, content := range jsons {
			path, _, err := createTempConfigFromContent(content, false, preflightPlaceholderIP, 19997, override)
			if err != nil {
				t.Fatalf("json build (override %d): %v", override, err)
			}
			coreAccepts(t, bin, path)
			os.Remove(path)
		}
	}
}

func TestCoreRejectsWhatThePreflightMustCatch(t *testing.T) {
	bin := coreBinary(t)
	bad := `{"inbounds":[{"port":1080,"protocol":"socks"}],"outbounds":[{"protocol":"vless","settings":{"vnext":[{"address":"1.2.3.4","port":443,"users":[{"id":"` + testUUID + `","encryption":"none"}]}]},"streamSettings":{"network":"ws","security":"tls","tlsSettings":{"fingerprint":"not-a-real-fingerprint"}}}]}`
	path := filepath.Join(t.TempDir(), "bad.json")
	if err := os.WriteFile(path, []byte(bad), 0644); err != nil {
		t.Fatal(err)
	}
	if err := exec.Command(bin, "run", "-test", "-c", path).Run(); err == nil {
		t.Fatalf("core accepted an invalid fingerprint")
	}
}

func installTestCore(t *testing.T, bin string) {
	t.Helper()
	if err := os.MkdirAll("xray", 0755); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(bin, "xray/xray"); err != nil {
		t.Fatal(err)
	}
}

func TestPreflightAcceptsValidXHTTPConfig(t *testing.T) {
	bin := coreBinary(t)
	enterTempDir(t)
	installTestCore(t, bin)
	if err := SaveXrayURLConfig(xhttpLink); err != nil {
		t.Fatal(err)
	}
	notes, err := PreflightXrayConfig([]int{443, 2053, 8443})
	if err != nil {
		t.Fatalf("preflight failed: %v", err)
	}
	if len(notes) != 0 {
		t.Fatalf("unexpected notes: %v", notes)
	}
}

func TestPreflightExplainsNonTLSPortRefusal(t *testing.T) {
	bin := coreBinary(t)
	enterTempDir(t)
	installTestCore(t, bin)
	if err := SaveXrayURLConfig(xhttpLink); err != nil {
		t.Fatal(err)
	}
	_, err := PreflightXrayConfig([]int{443, 8080})
	if err == nil || !strings.Contains(err.Error(), "for port 8080") || !strings.Contains(err.Error(), "non-TLS ports") {
		t.Fatalf("error = %v", err)
	}
	vmess := map[string]string{"add": "srv.test", "port": "443", "id": testUUID, "net": "ws", "path": "/w", "tls": "tls", "sni": "h.test"}
	data, _ := json.Marshal(vmess)
	if err := SaveXrayURLConfig("vmess://" + base64.StdEncoding.EncodeToString(data)); err != nil {
		t.Fatal(err)
	}
	if _, err := PreflightXrayConfig([]int{443, 8080}); err != nil {
		t.Fatalf("vmess on a non-TLS port must pass the core check: %v", err)
	}
}

func TestPreflightReportsNoteForAllowInsecure(t *testing.T) {
	bin := coreBinary(t)
	enterTempDir(t)
	installTestCore(t, bin)
	if err := SaveXrayURLConfig("vless://" + testUUID + "@srv.test:443?type=ws&security=tls&sni=a.test&allowInsecure=1"); err != nil {
		t.Fatal(err)
	}
	notes, err := PreflightXrayConfig(nil)
	if err != nil {
		t.Fatalf("preflight failed: %v", err)
	}
	if len(notes) != 1 || !strings.Contains(notes[0], "allowInsecure") {
		t.Fatalf("notes = %v", notes)
	}
}

func TestPreflightDistinguishesCoreRejection(t *testing.T) {
	bin := coreBinary(t)
	enterTempDir(t)
	installTestCore(t, bin)
	if err := SaveXrayURLConfig("vless://" + testUUID + "@srv.test:443?type=ws&security=tls&sni=a.test&fp=not-a-real-fingerprint"); err != nil {
		t.Fatal(err)
	}
	_, err := PreflightXrayConfig([]int{443})
	if err == nil || !strings.Contains(err.Error(), "the Xray core rejected your configuration for port 443") {
		t.Fatalf("error = %v", err)
	}
}

func TestPreflightDoesNotNeedReachableServer(t *testing.T) {
	bin := coreBinary(t)
	enterTempDir(t)
	installTestCore(t, bin)
	if err := SaveXrayURLConfig("vless://" + testUUID + "@unreachable.invalid:443?type=xhttp&security=tls&sni=unreachable.invalid&mode=auto"); err != nil {
		t.Fatal(err)
	}
	if _, err := PreflightXrayConfig([]int{443}); err != nil {
		t.Fatalf("an unreachable server must not fail the preflight: %v", err)
	}
}

func TestPreflightReportsMissingCoreBinary(t *testing.T) {
	enterTempDir(t)
	if err := SaveXrayURLConfig(xhttpLink); err != nil {
		t.Fatal(err)
	}
	_, err := PreflightXrayConfig([]int{443})
	if err == nil || !strings.Contains(err.Error(), "could not be started") {
		t.Fatalf("error = %v", err)
	}
}

func TestPreflightReportsInvalidConfigBeforeCore(t *testing.T) {
	enterTempDir(t)
	writeTestFile(t, "config/xray_config.json", jsonConfigWith(`{"network": "h2"}`, ""))
	if err := setActiveXrayFormat(XrayFormatJSON); err != nil {
		t.Fatal(err)
	}
	_, err := PreflightXrayConfig([]int{443})
	if err == nil || !strings.Contains(err.Error(), "your configuration is invalid") {
		t.Fatalf("error = %v", err)
	}
}