package scanner

import (
	"fmt"
	"net"
	"os"
	"strings"
	"testing"
	"unicode/utf8"
)

const (
	coreTestBanner      = "Xray 26.11.9 (Xray, Penetrates Everything.) 676eaf6 (go1.27.3 linux/amd64)\nA unified platform for anti-censorship.\n"
	coreTestInfoLine    = "2026/12/11 21:30:28.579854 [Info] infra/conf/serial: Reading config: &{Name:__CONFIG__ Format:json}\n"
	coreTestWebSocket   = "2026/12/11 21:30:28.579877 [Warning] common/errors: The feature WebSocket transport (with ALPN http/1.1, etc.) is deprecated, not recommended for using and might be removed. Please migrate to XHTTP H2 & H3 as soon as possible.\n"
	coreTestHostWarning = "2026/12/11 21:30:28.579882 [Warning] common/errors: This feature \"host\" in \"headers\" is deprecated, will be removed soon and being migrated to independent \"host\". Please update your config(s) according to release note and documentation before removal.\n"
	coreTestFatalBusy   = "Failed to start: app/proxyman/inbound: failed to listen TCP on 19999 > transport/internet: failed to listen on address: 127.0.0.1:19999 > transport/internet/tcp: failed to listen tcp on 127.0.0.1:19999 > listen tcp 127.0.0.1:19999: bind: address already in use\n"
	coreTestRootBusy    = "listen tcp 127.0.0.1:19999: bind: address already in use"
	coreTestLongPath    = "/data/data/com.termux/files/home/Clean-IP-Scanner/config/tmp/xray_config_1733922222333444555.json"
)

func coreTestFatalForPath(path, rootCause string) string {
	return "Failed to start: main: failed to load config files: [" + path + "] > infra/conf/serial: failed to decode config: &{Name:" + path + " Format:json} > infra/conf: failed to build outbound config with tag proxy > infra/conf: failed to build stream settings for outbound detour > infra/conf: Failed to build TLS config. > infra/conf: failed to apply the transport security settings of the first outbound > infra/conf: " + rootCause + "\n"
}

func installFakeCore(t *testing.T, output string, exitCode int) {
	t.Helper()
	if err := os.MkdirAll("xray", 0755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile("xray/core_output.txt", []byte(output), 0644); err != nil {
		t.Fatal(err)
	}
	script := fmt.Sprintf("#!/bin/sh\nfor last; do CONFIG=\"$last\"; done\nsed \"s|__CONFIG__|$CONFIG|g\" xray/core_output.txt >&2\nexit %d\n", exitCode)
	if err := os.WriteFile("xray/xray", []byte(script), 0755); err != nil {
		t.Fatal(err)
	}
}

func TestLongWebSocketWarningBeforeTheFatalErrorKeepsTheFatalError(t *testing.T) {
	output := coreTestBanner + coreTestInfoLine + coreTestWebSocket + coreTestHostWarning + coreTestFatalBusy
	if len(output) <= 500 {
		t.Fatalf("the fixture must exceed the old 500 character limit, got %d", len(output))
	}
	described := parseCoreOutput(output, nil).describe("exit status 255")
	for _, segment := range strings.Split(strings.TrimSpace(strings.TrimPrefix(coreTestFatalBusy, "Failed to start: ")), " > ") {
		if !strings.Contains(described, segment) {
			t.Fatalf("fatal chain segment %q is missing from:\n%s", segment, described)
		}
	}
	if !strings.Contains(described, "WebSocket transport") {
		t.Fatalf("the deprecation warning must still be reported")
	}
	if strings.Index(described, coreTestRootBusy) > strings.Index(described, "WebSocket transport") {
		t.Fatalf("the actual reason must come before the warnings:\n%s", described)
	}
}

func TestWebSocketDeprecationIsLabelledAsAWarningNotAnError(t *testing.T) {
	described := parseCoreOutput(coreTestBanner+coreTestWebSocket+coreTestFatalBusy, nil).describe("")
	reason := strings.Index(described, "app/proxyman/inbound")
	label := strings.Index(described, "Warnings printed by the core (these are not the cause of the failure):")
	warning := strings.Index(described, "WebSocket transport")
	if reason < 0 || label < 0 || warning < 0 || !(reason < label && label < warning) {
		t.Fatalf("reason, warning label and warning must appear in this order:\n%s", described)
	}
}

func TestFatalErrorSurvivesWhenCombinedOutputExceedsTheOldLimit(t *testing.T) {
	var sb strings.Builder
	sb.WriteString(coreTestBanner)
	for i := 0; i < 40; i++ {
		sb.WriteString(fmt.Sprintf("2026/12/11 21:30:%02d.000001 [Warning] common/errors: warning number %d is deprecated and will be removed in a later release of the core\n", i%60, i))
	}
	sb.WriteString(coreTestFatalBusy)
	output := sb.String()
	if len(output) < 3000 {
		t.Fatalf("fixture too small: %d", len(output))
	}
	described := parseCoreOutput(output, nil).describe("")
	if !strings.Contains(described, coreTestRootBusy) {
		t.Fatalf("the complete fatal error must remain visible:\n%s", described)
	}
	if strings.Count(described, "- [Warning]") > coreWarningsShown {
		t.Fatalf("warnings must be limited:\n%s", described)
	}
	if !strings.Contains(described, "more warning(s) not shown") {
		t.Fatalf("the number of hidden warnings must be reported")
	}
}

func TestConfigurationRejectionReasonIsNotTruncated(t *testing.T) {
	root := "unknown \"fingerprint\": not-a-real-fingerprint"
	fatal := coreTestFatalForPath(coreTestLongPath, root)
	if len(strings.TrimSpace(fatal)) <= 500 {
		t.Fatalf("the fatal line must exceed 500 characters, got %d", len(fatal))
	}
	described := parseCoreOutput(coreTestBanner+coreTestWebSocket+fatal, newCoreRedactor(coreTestLongPath)).describe("exit status 23")
	if !strings.Contains(described, root) {
		t.Fatalf("the actual rejection reason was lost:\n%s", described)
	}
	if strings.Contains(described, "omitted") || strings.Contains(described, "...") {
		t.Fatalf("a normal-sized fatal error must never be shortened:\n%s", described)
	}
	if strings.Contains(described, coreTestLongPath) || !strings.Contains(described, "[<config>]") {
		t.Fatalf("the long temporary path must be replaced by a placeholder:\n%s", described)
	}
}

func TestInformationalMessagesNeverHideTheFatalError(t *testing.T) {
	var sb strings.Builder
	sb.WriteString(coreTestBanner)
	for i := 0; i < 500; i++ {
		sb.WriteString(fmt.Sprintf("2026/12/11 21:30:28.%06d [Info] app/dispatcher: informational message number %d\n", i, i))
	}
	sb.WriteString("2026/12/11 21:30:28.999999 [Warning] core: Xray 26.11.9 started\n")
	sb.WriteString(coreTestFatalBusy)
	described := parseCoreOutput(sb.String(), nil).describe("")
	if !strings.Contains(described, coreTestRootBusy) {
		t.Fatalf("informational lines hid the fatal error")
	}
	if strings.Contains(described, "[Info]") || strings.Contains(described, "started") {
		t.Fatalf("informational lines must not be shown:\n%s", described)
	}
	if len(described) > 1200 {
		t.Fatalf("the report must stay short, got %d characters", len(described))
	}
}

func TestWarningOnlyOutputIsNotReportedAsAFatalError(t *testing.T) {
	parsed := parseCoreOutput(coreTestBanner+coreTestInfoLine+coreTestWebSocket+coreTestHostWarning, nil)
	if parsed.hasFatal() {
		t.Fatalf("warnings must never be classified as fatal")
	}
	described := parsed.describe("exit status 1")
	if !strings.Contains(described, "The core printed only warnings, which are not errors:") {
		t.Fatalf("warning-only output must say so:\n%s", described)
	}
	if strings.Contains(described, "these are not the cause of the failure") {
		t.Fatalf("warning-only output must not claim another cause exists:\n%s", described)
	}
	if parsed.startupDetail() != "" {
		t.Fatalf("a warning must not be recorded as a startup failure reason")
	}
	if strings.Contains(parsed.inline(), "WebSocket") {
		t.Fatalf("warning text must not be presented as the failure reason: %q", parsed.inline())
	}
}

func TestWarningOnlyCoreThatSucceedsIsNotAnError(t *testing.T) {
	enterTempDir(t)
	installFakeCore(t, coreTestBanner+coreTestWebSocket+coreTestHostWarning, 0)
	if err := SaveXrayURLConfig(xhttpLink); err != nil {
		t.Fatal(err)
	}
	if _, err := PreflightXrayConfig([]int{443}); err != nil {
		t.Fatalf("a core that only warns must not fail the preflight: %v", err)
	}
}

func TestPreflightShowsTheCompleteReasonFromAFakeCore(t *testing.T) {
	enterTempDir(t)
	root := "unknown \"fingerprint\": not-a-real-fingerprint"
	installFakeCore(t, coreTestBanner+coreTestWebSocket+coreTestHostWarning+coreTestFatalForPath("__CONFIG__", root), 23)
	if err := SaveXrayURLConfig(xhttpLink); err != nil {
		t.Fatal(err)
	}
	_, err := PreflightXrayConfig([]int{443})
	if err == nil {
		t.Fatalf("the fake core rejected the configuration")
	}
	message := err.Error()
	if !strings.HasPrefix(message, "the Xray core rejected your configuration for port 443: main: failed to load config files: [<config>]") {
		t.Fatalf("unexpected start of the message:\n%s", message)
	}
	for _, expected := range []string{"failed to build outbound config with tag proxy", "Failed to build TLS config.", root, "WebSocket transport"} {
		if !strings.Contains(message, expected) {
			t.Fatalf("%q is missing from:\n%s", expected, message)
		}
	}
	if strings.Contains(message, ".json") {
		t.Fatalf("the temporary config path leaked into the message:\n%s", message)
	}
}

func TestPreflightStillExplainsTheNonTLSRefusal(t *testing.T) {
	enterTempDir(t)
	installFakeCore(t, coreTestBanner+coreTestWebSocket+"Failed to start: main: failed to load config files: [__CONFIG__] > infra/conf: VLESS without TLS or REALITY to a public IP is not allowed\n", 23)
	if err := SaveXrayURLConfig(xhttpLink); err != nil {
		t.Fatal(err)
	}
	_, err := PreflightXrayConfig([]int{80})
	if err == nil || !strings.Contains(err.Error(), "Choose TLS ports") || !strings.Contains(err.Error(), "without TLS") {
		t.Fatalf("the non-TLS explanation must be kept: %v", err)
	}
}

func TestPreflightNeverRevealsSecretsEchoedByTheCore(t *testing.T) {
	enterTempDir(t)
	password := "SuperSecretPassw0rd-Value"
	link := "trojan://" + password + "@srv.test:443?security=tls&sni=cdn.test&type=tcp"
	installFakeCore(t, coreTestBanner+
		"Failed to start: main: failed to load config files: [__CONFIG__] > infra/conf: invalid password \""+password+"\" > infra/conf: unknown user "+testUUID+" > infra/conf: bad key AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA\n", 23)
	if err := SaveXrayURLConfig(link); err != nil {
		t.Fatal(err)
	}
	_, err := PreflightXrayConfig([]int{443})
	if err == nil {
		t.Fatalf("the fake core rejected the configuration")
	}
	message := err.Error()
	for _, secret := range []string{password, testUUID, strings.Repeat("A", 43)} {
		if strings.Contains(message, secret) {
			t.Fatalf("secret %q leaked:\n%s", secret, message)
		}
	}
	if !strings.Contains(message, coreHiddenValue) || !strings.Contains(message, "invalid password") {
		t.Fatalf("the message must stay useful while hiding the values:\n%s", message)
	}
}

func TestRedactorHidesEverySecretFormInTheConfigAndOutput(t *testing.T) {
	enterTempDir(t)
	config := `{"outbounds":[{"protocol":"vless","settings":{"vnext":[{"address":"srv.test","users":[{"id":"` + testUUID + `","encryption":"none"}]}]},"streamSettings":{"security":"reality","realitySettings":{"publicKey":"PUBKEY-0123456789-abcdefghijklmnopqrstuvwxy","shortId":"ab12cd34","serverName":"www.site.test"}}},{"protocol":"trojan","settings":{"servers":[{"password":"pa$$w0rd-Sample"}]}}]}`
	if err := os.WriteFile("cfg.json", []byte(config), 0644); err != nil {
		t.Fatal(err)
	}
	redactor := newCoreRedactor("cfg.json")
	output := "bad id " + testUUID + " and " + strings.ToUpper(testUUID) + " key PUBKEY-0123456789-abcdefghijklmnopqrstuvwxy sid ab12cd34 pw pa$$w0rd-Sample file cfg.json token " + strings.Repeat("x9", 25) + " host www.site.test"
	cleaned := redactor.apply(output)
	for _, secret := range []string{testUUID, strings.ToUpper(testUUID), "PUBKEY-0123456789", "ab12cd34", "pa$$w0rd-Sample", strings.Repeat("x9", 25), "cfg.json"} {
		if strings.Contains(cleaned, secret) {
			t.Fatalf("%q survived redaction: %s", secret, cleaned)
		}
	}
	if !strings.Contains(cleaned, "www.site.test") {
		t.Fatalf("non-secret values such as the server name must be kept: %s", cleaned)
	}
}

func TestRedactorIgnoresMissingOrBrokenConfigFiles(t *testing.T) {
	enterTempDir(t)
	if secrets := collectConfigSecrets("absent.json"); secrets != nil {
		t.Fatalf("a missing file has no secrets")
	}
	os.WriteFile("broken.json", []byte("{not json"), 0644)
	if secrets := collectConfigSecrets("broken.json"); secrets != nil {
		t.Fatalf("a broken file has no secrets")
	}
	if got := (*coreRedactor)(nil).apply("plain text " + testUUID); strings.Contains(got, testUUID) {
		t.Fatalf("pattern based hiding must work without a config file")
	}
}

func TestHugeOutputIsBoundedAndKeepsTheRootCause(t *testing.T) {
	filler := strings.Repeat("infra/conf: intermediate step with a lot of detail > ", 20000)
	fatal := "Failed to start: main: failed to load config files: [x] > " + filler + "infra/conf: " + coreTestRootBusy + "\n"
	described := parseCoreOutput(coreTestBanner+fatal, nil).describe("")
	if len(described) > 8000 {
		t.Fatalf("a pathological output must stay bounded, got %d bytes", len(described))
	}
	if !strings.Contains(described, coreTestRootBusy) {
		t.Fatalf("the root cause at the end must survive:\n%s", described[len(described)-400:])
	}
	if !strings.Contains(described, "characters omitted") {
		t.Fatalf("omission must be reported explicitly")
	}
}

func TestMultiByteTextIsNeverCutInsideACharacter(t *testing.T) {
	persian := strings.Repeat("خطا در پیکربندی ", 800)
	for padding := 0; padding < 5; padding++ {
		pad := strings.Repeat("a", padding)
		output := "Failed to start: main: " + pad + persian + " > infra/conf: ریشه‌ی خطا\n" +
			"[Warning] " + pad + persian + " deprecated\n" +
			pad + persian + "\n"
		for _, parsed := range []coreOutput{parseCoreOutput(output, nil), parseCoreOutput(strings.Split(output, "\n")[2], nil)} {
			for _, text := range []string{parsed.describe(""), parsed.inline()} {
				if !utf8.ValidString(text) {
					t.Fatalf("padding %d: the text contains an invalid UTF-8 sequence", padding)
				}
			}
		}
		if described := parseCoreOutput(output, nil).describe(""); !strings.Contains(described, "ریشه‌ی خطا") {
			t.Fatalf("padding %d: the end of a long multi-byte fatal line must survive", padding)
		}
	}
}

func TestLineClassification(t *testing.T) {
	cases := []struct {
		line string
		want coreLineKind
	}{
		{"Failed to start: main: failed to load config files: [x]", coreLineFatal},
		{"[Error] app/dispatcher: something broke", coreLineFatal},
		{"panic: runtime error: index out of range", coreLineFatal},
		{"fatal error: all goroutines are asleep", coreLineFatal},
		{"Failed to start: network ws is deprecated and was removed", coreLineFatal},
		{"main: failed to load config files: [x]", coreLineFatal},
		{"[Warning] common/errors: The feature WebSocket transport is deprecated", coreLineWarning},
		{"This feature is deprecated and will be removed", coreLineWarning},
		{"[Warning] core: Xray 26.11.9 started", coreLineInfo},
		{"[Info] infra/conf/serial: Reading config", coreLineInfo},
		{"[Debug] something", coreLineInfo},
		{"some unrecognised line", coreLineOther},
	}
	for _, c := range cases {
		if got := classifyCoreLine(c.line); got != c.want {
			t.Errorf("classifyCoreLine(%q) = %d, want %d", c.line, got, c.want)
		}
	}
}

func TestTimestampsAreRemovedAndRepeatedWarningsCollapse(t *testing.T) {
	output := "2026/12/11 21:30:28.000001 [Warning] common/errors: same warning is deprecated\n2026/12/11 21:30:29.000002 [Warning] common/errors: same warning is deprecated\n"
	parsed := parseCoreOutput(output, nil)
	if len(parsed.warnings) != 1 || strings.Contains(parsed.warnings[0], "2026/") {
		t.Fatalf("warnings = %v", parsed.warnings)
	}
}

func TestFatalLineThatMentionsDeprecationStaysFatal(t *testing.T) {
	parsed := parseCoreOutput("Failed to start: infra/conf: the ws network is deprecated and has been removed\n", nil)
	if !parsed.hasFatal() || len(parsed.warnings) != 0 {
		t.Fatalf("a rejection must not be downgraded to a warning: %+v", parsed)
	}
}

func TestUnknownLinesAreShownWhenNoFatalMarkerExists(t *testing.T) {
	described := parseCoreOutput(coreTestBanner+"unknown command: frobnicate\n", nil).describe("exit status 2")
	if !strings.Contains(described, "unknown command: frobnicate") {
		t.Fatalf("an unrecognised message may be the real reason and must be shown:\n%s", described)
	}
}

func TestSilentFailureStillReportsTheExitStatus(t *testing.T) {
	described := parseCoreOutput(coreTestBanner, nil).describe("exit status 23")
	if !strings.Contains(described, "exit status 23") || !strings.Contains(described, "printed no error message") {
		t.Fatalf("unexpected message: %s", described)
	}
}

func TestLegacySummaryFunctionUsesTheNewLogic(t *testing.T) {
	summary := summarizeCoreOutput(coreTestBanner + coreTestWebSocket + coreTestFatalBusy)
	if !strings.Contains(summary, coreTestRootBusy) {
		t.Fatalf("summary lost the reason:\n%s", summary)
	}
}

func TestRuntimeStartupFailureReportsTheCompleteReasonAndHidesSecrets(t *testing.T) {
	enterTempDir(t)
	resetXrayDiag()
	t.Cleanup(resetXrayDiag)
	installFakeCore(t, coreTestBanner+coreTestWebSocket+coreTestHostWarning+
		"Failed to start: main: failed to load config files: [__CONFIG__] > infra/conf: invalid id "+testUUID+" > infra/conf: "+coreTestRootBusy+"\n", 255)
	if err := SaveXrayURLConfig(xhttpLink); err != nil {
		t.Fatal(err)
	}
	recv, _ := testIPViaXray(&net.IPAddr{IP: net.ParseIP("1.2.3.4")}, 0)
	if recv != 0 {
		t.Fatalf("a rejected core cannot produce a successful test")
	}
	report := GetXrayDiagInfo()
	if !strings.Contains(report, coreTestRootBusy) || !strings.Contains(report, "core rejected config:") {
		t.Fatalf("the report must contain the complete reason:\n%s", report)
	}
	if strings.Contains(report, testUUID) || strings.Contains(report, "WebSocket transport") {
		t.Fatalf("the report leaked a secret or promoted a warning into the reason:\n%s", report)
	}
}

func TestRuntimeStartupFailureHidesPasswordsTakenFromTheConfig(t *testing.T) {
	enterTempDir(t)
	resetXrayDiag()
	t.Cleanup(resetXrayDiag)
	password := "RuntimeSecret-Pw-123"
	installFakeCore(t, coreTestBanner+
		"Failed to start: main: failed to load config files: [__CONFIG__] > infra/conf: invalid password \""+password+"\" > infra/conf: "+coreTestRootBusy+"\n", 255)
	if err := SaveXrayURLConfig("trojan://" + password + "@srv.test:443?security=tls&sni=cdn.test&type=tcp"); err != nil {
		t.Fatal(err)
	}
	testIPViaXray(&net.IPAddr{IP: net.ParseIP("1.2.3.4")}, 0)
	report := GetXrayDiagInfo()
	if strings.Contains(report, password) {
		t.Fatalf("a password from the configuration leaked into the scan report:\n%s", report)
	}
	if !strings.Contains(report, "invalid password") || !strings.Contains(report, coreTestRootBusy) {
		t.Fatalf("the report must stay useful:\n%s", report)
	}
}