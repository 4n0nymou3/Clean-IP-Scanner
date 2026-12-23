package scanner

import (
	"os"
	"strings"
	"testing"
)

func flatJSONConfig(protocol, settings, stream string) string {
	return `{"inbounds":[{"port":1080,"protocol":"socks"}],"outbounds":[{"tag":"proxy","protocol":"` + protocol +
		`","settings":` + settings + `,"streamSettings":` + stream + `,"mux":{"enabled":true}}]}`
}

const tlsRawStream = `{"method":"raw","security":"tls","tlsSettings":{"serverName":"cdn.test"}}`

func flatCases() map[string][2]string {
	return map[string][2]string{
		"vless flat":      {"vless", `{"address":"orig.test","port":443,"id":"` + testUUID + `","encryption":"none"}`},
		"vless legacy":    {"vless", `{"vnext":[{"address":"orig.test","port":443,"users":[{"id":"` + testUUID + `","encryption":"none"}]}]}`},
		"vless multiplex": {"vless", `{"address":"orig.test","port":443,"id":"` + testUUID + `","encryption":"none","multiplex":{"maxInnerConns":8}}`},
		"vmess flat":      {"vmess", `{"address":"orig.test","port":443,"id":"` + testUUID + `","security":"auto"}`},
		"vmess legacy":    {"vmess", `{"vnext":[{"address":"orig.test","port":443,"users":[{"id":"` + testUUID + `","alterId":0,"security":"auto"}]}]}`},
		"trojan flat":     {"trojan", `{"address":"orig.test","port":443,"password":"pw-test"}`},
		"trojan legacy":   {"trojan", `{"servers":[{"address":"orig.test","port":443,"password":"pw-test"}]}`},
		"ss flat":         {"shadowsocks", `{"address":"orig.test","port":443,"method":"aes-256-gcm","password":"pw-test"}`},
		"ss legacy":       {"shadowsocks", `{"servers":[{"address":"orig.test","port":443,"method":"aes-256-gcm","password":"pw-test"}]}`},
	}
}

func TestJSONBothFormatsProduceFlatOutput(t *testing.T) {
	for name, c := range flatCases() {
		cfg := buildFromJSON(t, flatJSONConfig(c[0], c[1], tlsRawStream), "198.51.100.9", 2053)
		proxy := proxyOf(t, cfg)
		settings := sub(t, proxy, "settings")
		if settings["address"] != "198.51.100.9" || settings["port"] != float64(2053) {
			t.Fatalf("%s: settings = %v", name, settings)
		}
		for _, key := range []string{"vnext", "servers", "alterId"} {
			if _, has := settings[key]; has {
				t.Fatalf("%s: %s must not be emitted", name, key)
			}
		}
		if _, has := proxy["mux"]; has {
			t.Fatalf("%s: legacy mux must not be emitted", name)
		}
		ss := streamOf(t, proxy)
		if _, has := ss["network"]; has || ss["method"] != "raw" {
			t.Fatalf("%s: stream = %v", name, ss)
		}
	}
}

func TestCoreAcceptsBothJSONFormats(t *testing.T) {
	if _, err := os.Stat("./xray/xray"); err != nil {
		t.Skip("core binary not available")
	}
	for name, c := range flatCases() {
		path, _, err := createTempConfigFromContent(flatJSONConfig(c[0], c[1], tlsRawStream), false, preflightPlaceholderIP, 19999, 0)
		if err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		err = runXrayConfigTest(path)
		os.Remove(path)
		if err != nil {
			t.Fatalf("%s: %v", name, err)
		}
	}
}

func TestStreamMethodOverridesNetwork(t *testing.T) {
	stream := `{"network":"raw","method":"xhttp","security":"tls","xhttpSettings":{"path":"/m"}}`
	settings := flatCases()["vless flat"][1]
	ss := streamOf(t, proxyOf(t, buildFromJSON(t, flatJSONConfig("vless", settings, stream), "198.51.100.9", 0)))
	if ss["method"] != "xhttp" {
		t.Fatalf("stream = %v", ss)
	}
	bad := `{"method":"quic","security":"tls"}`
	_, _, err := createTempConfigFromContent(flatJSONConfig("vless", settings, bad), false, "198.51.100.9", 19999, 0)
	if err == nil || !strings.Contains(err.Error(), "removed from the Xray core") {
		t.Fatalf("error = %v", err)
	}
}

func TestDialerProxyLegacySettingsAreFlattened(t *testing.T) {
	content := `{"inbounds":[{"port":1080,"protocol":"socks"}],"outbounds":[
		{"tag":"proxy","protocol":"vless","settings":{"address":"orig.test","port":443,"id":"` + testUUID + `","encryption":"none"},
		"streamSettings":{"method":"raw","security":"tls","sockopt":{"dialerProxy":"direct"}}},
		{"tag":"direct","protocol":"socks","settings":{"servers":[{"address":"127.0.0.1","port":1081,"users":[{"user":"u","pass":"p"}]}]}}]}`
	cfg := buildFromJSON(t, content, "198.51.100.9", 0)
	outbounds := cfg["outbounds"].([]interface{})
	if len(outbounds) != 2 {
		t.Fatalf("outbounds = %v", outbounds)
	}
	settings := sub(t, outbounds[1].(map[string]interface{}), "settings")
	if settings["address"] != "127.0.0.1" || settings["user"] != "u" || settings["pass"] != "p" {
		t.Fatalf("dialer settings = %v", settings)
	}
}

func TestLegacyListsWithSeveralServersAreRejected(t *testing.T) {
	server := `{"address":"a.test","port":443,"password":"pw-test"}`
	content := flatJSONConfig("trojan", `{"servers":[`+server+`,`+server+`]}`, tlsRawStream)
	_, _, err := createTempConfigFromContent(content, false, "198.51.100.9", 19999, 0)
	if err == nil || !strings.Contains(err.Error(), "exactly one") {
		t.Fatalf("error = %v", err)
	}
}