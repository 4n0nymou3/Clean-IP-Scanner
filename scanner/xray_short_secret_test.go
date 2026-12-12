package scanner

import (
	"net"
	"os"
	"strings"
	"testing"
)

const shortSecretJSONConfig = `{"inbounds":[{"port":10808,"protocol":"socks","settings":{"udp":false}}],"outbounds":[{"protocol":"trojan","settings":{"servers":[{"address":"srv.test","port":443,"password":"q"}]},"streamSettings":{"network":"tcp","security":"tls","tlsSettings":{"serverName":"cdn.test"}}}]}`

func tokensOf(text string) []string {
	tokens := strings.FieldsFunc(text, func(r rune) bool {
		return strings.ContainsRune(" \t\r\n\"'`()[]{}<>,;=|:@", r)
	})
	for i, token := range tokens {
		tokens[i] = strings.TrimRight(token, ".!?")
	}
	return tokens
}

func hasToken(text, token string) bool {
	for _, candidate := range tokensOf(text) {
		if candidate == token {
			return true
		}
	}
	return false
}

func requireNoToken(t *testing.T, text string, secrets ...string) {
	t.Helper()
	for _, secret := range secrets {
		if hasToken(text, secret) {
			t.Fatalf("the secret %q is visible in:\n%s", secret, text)
		}
	}
}

func writeShortSecretConfig(t *testing.T, name string) string {
	t.Helper()
	config := `{"outbounds":[{"protocol":"vless","settings":{"vnext":[{"address":"srv.test","port":443,"users":[{"id":"7","encryption":"none"}]}]},"streamSettings":{"security":"reality","realitySettings":{"publicKey":"PUBKEY-0123456789-abcdefghijklmnopqrstuvwxy","shortId":"ab","serverName":"www.site.test"}}},{"protocol":"trojan","settings":{"servers":[{"password":"x!z"}]}},{"protocol":"shadowsocks","settings":{"servers":[{"password":"k9"}]}},{"protocol":"vless","streamSettings":{"realitySettings":{"shortIds":["q","","9f"]}}}]}`
	if err := os.WriteFile(name, []byte(config), 0644); err != nil {
		t.Fatal(err)
	}
	return name
}

func TestCollectedSecretsKeepEveryNonEmptyValueWhateverItsLength(t *testing.T) {
	enterTempDir(t)
	config := `{"outbounds":[{"settings":{"users":[{"id":"a"},{"id":""},{"password":"bc"},{"shortIds":["d","","ef"]},{"key":"line1\nline2"}]}}]}`
	if err := os.WriteFile("cfg.json", []byte(config), 0644); err != nil {
		t.Fatal(err)
	}
	got := map[string]bool{}
	for _, secret := range collectConfigSecrets("cfg.json") {
		got[secret] = true
	}
	for _, want := range []string{"a", "bc", "d", "ef", "line1\nline2", "line1", "line2"} {
		if !got[want] {
			t.Fatalf("%q must be treated as a secret, got %v", want, got)
		}
	}
	if got[""] {
		t.Fatalf("an empty value is not a secret")
	}
	if len(got) != 7 {
		t.Fatalf("unexpected secrets: %v", got)
	}
}

func TestRedactorHidesSecretsOfEveryLengthInEveryEchoedForm(t *testing.T) {
	enterTempDir(t)
	redactor := newCoreRedactor(writeShortSecretConfig(t, "cfg.json"))
	output := "bad id \"7\" password ab short ids [q, 9f] pass x!z key (k9) sid=ab, user 7: failed. long PUBKEY-0123456789-abcdefghijklmnopqrstuvwxy at 127.0.0.1:19999 host www.site.test file cfg.json"
	cleaned := redactor.apply(output)
	requireNoToken(t, cleaned, "7", "ab", "q", "9f", "x!z", "k9")
	if strings.Contains(cleaned, "PUBKEY-0123456789") || strings.Contains(cleaned, "cfg.json") {
		t.Fatalf("a long secret or the config path survived:\n%s", cleaned)
	}
	for _, kept := range []string{"127.0.0.1:19999", "www.site.test", "bad id", "password", "failed."} {
		if !strings.Contains(cleaned, kept) {
			t.Fatalf("unrelated text %q was destroyed:\n%s", kept, cleaned)
		}
	}
	if got := strings.Count(cleaned, coreHiddenValue); got < 9 {
		t.Fatalf("expected every echoed secret to be replaced, got %d replacements:\n%s", got, cleaned)
	}
}

func TestRedactorIsExactForShortSecretsAndLeavesNumbersAndWordsAlone(t *testing.T) {
	redactor := &coreRedactor{secrets: []string{"1", "ab"}}
	cases := map[string]string{
		"invalid id 1":                       "invalid id [hidden]",
		"invalid id \"ab\".":                 "invalid id \"[hidden]\".",
		"listen tcp 127.0.0.1:19999: failed": "listen tcp 127.0.0.1:19999: failed",
		"about 100 abs and cab":              "about 100 abs and cab",
		"[ab] (1) ab, 1;":                    "[[hidden]] ([hidden]) [hidden], [hidden];",
		"":                                   "",
	}
	for input, want := range cases {
		if got := redactor.apply(input); got != want {
			t.Fatalf("apply(%q) = %q, want %q", input, got, want)
		}
	}
}

func TestRedactorNeverCorruptsItsOwnPlaceholders(t *testing.T) {
	redactor := &coreRedactor{secrets: []string{"h", "i", "d", "e", "n", "c"}, paths: []string{"cfg.json"}}
	got := redactor.apply("h i d e n file cfg.json c")
	want := "[hidden] [hidden] [hidden] [hidden] [hidden] file <config> [hidden]"
	if got != want {
		t.Fatalf("got %q, want %q", got, want)
	}
}

func TestLongestSecretIsHiddenWholeWhenShorterOnesAreInsideIt(t *testing.T) {
	redactor := &coreRedactor{secrets: []string{"ab", "abcdef-secret"}}
	got := redactor.apply("token abcdef-secret and ab")
	if got != "token [hidden] and [hidden]" {
		t.Fatalf("got %q", got)
	}
}

func TestSymbolSecretsDoNotChangeHowLinesAreClassified(t *testing.T) {
	redactor := &coreRedactor{secrets: []string{"[", "]", ">", "e", "r"}}
	parsed := parseCoreOutput(coreTestBanner+coreTestWebSocket+coreTestFatalBusy, redactor)
	if !parsed.hasFatal() {
		t.Fatalf("redaction must not turn a fatal line into something else")
	}
	described := parsed.describe("exit status 255")
	if !strings.Contains(described, "bind: address already in use") {
		t.Fatalf("the reason must survive:\n%s", described)
	}
	if !strings.Contains(described, "The core") && !strings.Contains(described, "Warnings printed by the core") {
		t.Fatalf("the warning section must survive:\n%s", described)
	}
}

func TestShortSecretsInsideMultiLineValuesAreStillHidden(t *testing.T) {
	enterTempDir(t)
	if err := os.WriteFile("cfg.json", []byte(`{"outbounds":[{"settings":{"servers":[{"password":"line-one\nline-two"}]}}]}`), 0644); err != nil {
		t.Fatal(err)
	}
	cleaned := parseCoreOutput("Failed to start: bad password line-one\nline-two echoed\n[Error] again line-two\n", newCoreRedactor("cfg.json")).describe("")
	if strings.Contains(cleaned, "line-one") || strings.Contains(cleaned, "line-two") {
		t.Fatalf("a multi-line secret leaked:\n%s", cleaned)
	}
}

func TestPreflightHidesShortSecretsFromUrlConfigs(t *testing.T) {
	for _, secret := range []string{"7", "ab", "k9z"} {
		enterTempDir(t)
		installFakeCore(t, coreTestBanner+
			"Failed to start: main: failed to load config files: [__CONFIG__] > infra/conf: invalid password \""+secret+"\" > infra/conf: unknown user "+secret+" > infra/conf: "+coreTestRootBusy+"\n", 23)
		if err := SaveXrayURLConfig("trojan://" + secret + "@srv.test:443?security=tls&sni=cdn.test&type=tcp"); err != nil {
			t.Fatal(err)
		}
		_, err := PreflightXrayConfig([]int{443})
		if err == nil {
			t.Fatalf("the fake core rejected the configuration")
		}
		message := err.Error()
		requireNoToken(t, message, secret)
		for _, kept := range []string{"invalid password", "unknown user", coreTestRootBusy, coreHiddenValue} {
			if !strings.Contains(message, kept) {
				t.Fatalf("secret %q: %q is missing from the useful message:\n%s", secret, kept, message)
			}
		}
	}
}

func TestPreflightHidesShortSecretsFromJsonConfigs(t *testing.T) {
	enterTempDir(t)
	installFakeCore(t, coreTestBanner+
		"Failed to start: main: failed to load config files: [__CONFIG__] > infra/conf: invalid password \"q\" > infra/conf: "+coreTestRootBusy+"\n", 23)
	if err := SaveXrayJSONConfig(shortSecretJSONConfig); err != nil {
		t.Fatal(err)
	}
	_, err := PreflightXrayConfig([]int{443})
	if err == nil {
		t.Fatalf("the fake core rejected the configuration")
	}
	requireNoToken(t, err.Error(), "q")
	if !strings.Contains(err.Error(), "invalid password") || !strings.Contains(err.Error(), coreTestRootBusy) {
		t.Fatalf("the message must stay useful:\n%s", err.Error())
	}
}

func TestRuntimeDiagnosticsHideShortSecrets(t *testing.T) {
	for _, secret := range []string{"7", "ab", "k9z"} {
		enterTempDir(t)
		resetXrayDiag()
		t.Cleanup(resetXrayDiag)
		installFakeCore(t, coreTestBanner+
			"Failed to start: main: failed to load config files: [__CONFIG__] > infra/conf: invalid password \""+secret+"\" > infra/conf: unknown user "+secret+" > infra/conf: "+coreTestRootBusy+"\n", 255)
		if err := SaveXrayURLConfig("trojan://" + secret + "@srv.test:443?security=tls&sni=cdn.test&type=tcp"); err != nil {
			t.Fatal(err)
		}
		recv, _ := testIPViaXray(&net.IPAddr{IP: net.ParseIP("1.2.3.4")}, 0)
		if recv != 0 {
			t.Fatalf("a rejected core cannot produce a successful test")
		}
		report := GetXrayDiagInfo()
		requireNoToken(t, report, secret)
		for _, kept := range []string{"core rejected config:", "invalid password", "unknown user", coreTestRootBusy, coreHiddenValue} {
			if !strings.Contains(report, kept) {
				t.Fatalf("secret %q: %q is missing from the useful report:\n%s", secret, kept, report)
			}
		}
	}
}

func TestRuntimeStartupTimeoutDetailHidesShortSecrets(t *testing.T) {
	enterTempDir(t)
	resetXrayDiag()
	t.Cleanup(resetXrayDiag)
	installFakeCore(t, coreTestBanner+"some unclassified line mentioning ab and 7\n", 255)
	if err := SaveXrayURLConfig("trojan://ab@srv.test:443?security=tls&sni=cdn.test&type=tcp"); err != nil {
		t.Fatal(err)
	}
	testIPViaXray(&net.IPAddr{IP: net.ParseIP("1.2.3.4")}, 0)
	report := GetXrayDiagInfo()
	requireNoToken(t, report, "ab")
	if !strings.Contains(report, "some unclassified line mentioning") {
		t.Fatalf("unrelated text must stay:\n%s", report)
	}
}

func TestUrlParseErrorsDoNotEchoTheLinkWithItsCredentials(t *testing.T) {
	_, err := parseVlessURL("vless://"+testUUID+"@srv.test:abc?type=tcp", "1.2.3.4", 0)
	if err == nil {
		t.Fatalf("a link with an invalid port must be rejected")
	}
	if strings.Contains(err.Error(), testUUID) || strings.Contains(err.Error(), "srv.test") || !strings.HasPrefix(err.Error(), "invalid VLESS URL:") {
		t.Fatalf("unexpected message: %s", err.Error())
	}
	_, err = parseTrojanURL("trojan://ab@srv.test:abc?security=tls", "1.2.3.4", 0)
	if err == nil {
		t.Fatalf("a link with an invalid port must be rejected")
	}
	if hasToken(err.Error(), "ab") || strings.Contains(err.Error(), "srv.test") || !strings.HasPrefix(err.Error(), "invalid config URL:") {
		t.Fatalf("unexpected message: %s", err.Error())
	}
}