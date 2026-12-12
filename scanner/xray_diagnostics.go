package scanner

import (
	"encoding/json"
	"errors"
	"fmt"
	"net/url"
	"os"
	"regexp"
	"sort"
	"strings"
	"unicode"
	"unicode/utf8"
)

const (
	coreFatalMaxRunes     = 4000
	coreFatalHeadRunes    = 600
	coreWarningMaxRunes   = 300
	coreWarningsShown     = 2
	coreOtherLinesShown   = 5
	coreOtherLineMaxRunes = 300
	coreShortSecretMaxLen = 3
	coreChainSeparator    = " > "
	coreHiddenValue       = "[hidden]"
	coreConfigPlaceholder = "<config>"
)

var (
	coreTimestampPattern = regexp.MustCompile(`^\d{4}/\d{2}/\d{2} \d{2}:\d{2}:\d{2}(\.\d+)? `)
	coreBannerPattern    = regexp.MustCompile(`^Xray v?\d`)
	coreUUIDPattern      = regexp.MustCompile(`(?i)\b[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}\b`)
	coreLongTokenPattern = regexp.MustCompile(`[A-Za-z0-9_-]{40,}`)
	coreSecretKeys       = map[string]bool{
		"id": true, "uuid": true, "password": true, "publickey": true, "privatekey": true,
		"shortid": true, "shortids": true, "psk": true, "secret": true, "auth": true,
		"seed": true, "token": true, "passphrase": true, "key": true,
	}
)

type coreLineKind int

const (
	coreLineIgnored coreLineKind = iota
	coreLineFatal
	coreLineWarning
	coreLineInfo
	coreLineOther
)

type coreRedactor struct {
	secrets []string
	paths   []string
}

type coreRedactionRule struct {
	value       string
	replacement string
	wholeToken  bool
}

type coreOutput struct {
	fatal    []string
	warnings []string
	other    []string
}

func collectConfigSecrets(configPath string) []string {
	data, err := os.ReadFile(configPath)
	if err != nil {
		return nil
	}
	var root interface{}
	if json.Unmarshal(data, &root) != nil {
		return nil
	}
	found := map[string]bool{}
	var walk func(node interface{}, secretKey bool)
	walk = func(node interface{}, secretKey bool) {
		switch value := node.(type) {
		case map[string]interface{}:
			for key, child := range value {
				walk(child, coreSecretKeys[strings.ToLower(key)])
			}
		case []interface{}:
			for _, child := range value {
				walk(child, secretKey)
			}
		case string:
			if secretKey && value != "" {
				found[value] = true
				for _, piece := range strings.FieldsFunc(value, func(r rune) bool { return r == '\n' || r == '\r' }) {
					found[piece] = true
				}
			}
		}
	}
	walk(root, false)
	secrets := make([]string, 0, len(found))
	for value := range found {
		secrets = append(secrets, value)
	}
	sort.Slice(secrets, func(a, b int) bool {
		if len(secrets[a]) != len(secrets[b]) {
			return len(secrets[a]) > len(secrets[b])
		}
		return secrets[a] < secrets[b]
	})
	return secrets
}

func newCoreRedactor(configPath string) *coreRedactor {
	redactor := &coreRedactor{secrets: collectConfigSecrets(configPath)}
	if configPath != "" {
		redactor.paths = []string{configPath}
	}
	return redactor
}

func isCoreDelimiter(r rune) bool {
	return unicode.IsSpace(r) || strings.ContainsRune("\"'`()[]{}<>,;=|:@", r)
}

func coreBoundaryBefore(text string, at int) bool {
	if at == 0 {
		return true
	}
	previous, _ := utf8.DecodeLastRuneInString(text[:at])
	return isCoreDelimiter(previous)
}

func coreBoundaryAfter(text string, end int) bool {
	if end >= len(text) {
		return true
	}
	next, size := utf8.DecodeRuneInString(text[end:])
	if isCoreDelimiter(next) {
		return true
	}
	if strings.ContainsRune(".!?", next) {
		rest := text[end+size:]
		if rest == "" {
			return true
		}
		following, _ := utf8.DecodeRuneInString(rest)
		return isCoreDelimiter(following)
	}
	return false
}

func (rule coreRedactionRule) matchesAt(text string, at int) bool {
	if !strings.HasPrefix(text[at:], rule.value) {
		return false
	}
	if !rule.wholeToken {
		return true
	}
	return coreBoundaryBefore(text, at) && coreBoundaryAfter(text, at+len(rule.value))
}

func (r *coreRedactor) rules() []coreRedactionRule {
	rules := make([]coreRedactionRule, 0, len(r.paths)+len(r.secrets))
	for _, path := range r.paths {
		if path != "" {
			rules = append(rules, coreRedactionRule{value: path, replacement: coreConfigPlaceholder})
		}
	}
	for _, secret := range r.secrets {
		if secret != "" {
			rules = append(rules, coreRedactionRule{
				value:       secret,
				replacement: coreHiddenValue,
				wholeToken:  utf8.RuneCountInString(secret) <= coreShortSecretMaxLen,
			})
		}
	}
	sort.SliceStable(rules, func(a, b int) bool {
		return len(rules[a].value) > len(rules[b].value)
	})
	return rules
}

func (r *coreRedactor) redactKnown(text string) string {
	rules := r.rules()
	if len(rules) == 0 {
		return text
	}
	var out strings.Builder
	out.Grow(len(text))
	for i := 0; i < len(text); {
		matched := false
		for _, rule := range rules {
			if rule.matchesAt(text, i) {
				out.WriteString(rule.replacement)
				i += len(rule.value)
				matched = true
				break
			}
		}
		if !matched {
			out.WriteByte(text[i])
			i++
		}
	}
	return out.String()
}

func (r *coreRedactor) apply(text string) string {
	if r != nil {
		text = r.redactKnown(text)
	}
	text = coreUUIDPattern.ReplaceAllString(text, coreHiddenValue)
	return coreLongTokenPattern.ReplaceAllString(text, coreHiddenValue)
}

func classifyCoreLine(text string) coreLineKind {
	lower := strings.ToLower(text)
	switch {
	case strings.HasPrefix(lower, "failed to start"),
		strings.Contains(lower, "[error]"),
		strings.HasPrefix(lower, "panic:"),
		strings.HasPrefix(lower, "fatal error:"):
		return coreLineFatal
	case strings.Contains(lower, "core: xray") && strings.Contains(lower, " started"):
		return coreLineInfo
	case strings.Contains(lower, "[warning]"), strings.Contains(lower, "deprecat"):
		return coreLineWarning
	case strings.Contains(lower, "[info]"), strings.Contains(lower, "[debug]"):
		return coreLineInfo
	case strings.HasPrefix(lower, "main:"),
		strings.HasPrefix(lower, "infra/conf"),
		strings.Contains(lower, "failed to load config"):
		return coreLineFatal
	}
	return coreLineOther
}

func parseCoreOutput(out string, redactor *coreRedactor) coreOutput {
	var parsed coreOutput
	seenWarnings := map[string]bool{}
	for _, raw := range strings.Split(out, "\n") {
		line := strings.TrimSpace(raw)
		if line == "" || coreBannerPattern.MatchString(line) || strings.HasPrefix(line, "A unified platform") {
			continue
		}
		text := strings.TrimSpace(coreTimestampPattern.ReplaceAllString(line, ""))
		if text == "" {
			continue
		}
		kind := classifyCoreLine(text)
		text = redactor.apply(text)
		switch kind {
		case coreLineFatal:
			parsed.fatal = append(parsed.fatal, text)
		case coreLineWarning:
			if !seenWarnings[text] {
				seenWarnings[text] = true
				parsed.warnings = append(parsed.warnings, text)
			}
		case coreLineOther:
			parsed.other = append(parsed.other, text)
		}
	}
	return parsed
}

func (c coreOutput) hasFatal() bool {
	return len(c.fatal) > 0
}

func limitRunes(text string, max int) string {
	runes := []rune(text)
	if len(runes) <= max {
		return text
	}
	return string(runes[:max]) + "..."
}

func limitKeepingEnd(text string, max, head int) string {
	runes := []rune(text)
	if len(runes) <= max {
		return text
	}
	omitted := len(runes) - max
	tail := max - head
	return string(runes[:head]) + fmt.Sprintf(" ... [%d characters omitted] ... ", omitted) + string(runes[len(runes)-tail:])
}

func stripFailedToStart(text string) string {
	const prefix = "failed to start:"
	if strings.HasPrefix(strings.ToLower(text), prefix) {
		return strings.TrimSpace(text[len(prefix):])
	}
	return text
}

func formatFatalLine(text string) string {
	text = limitKeepingEnd(stripFailedToStart(text), coreFatalMaxRunes, coreFatalHeadRunes)
	parts := strings.Split(text, coreChainSeparator)
	for i := 1; i < len(parts); i++ {
		parts[i] = "  > " + strings.TrimSpace(parts[i])
	}
	parts[0] = strings.TrimSpace(parts[0])
	return strings.Join(parts, "\n")
}

func formatWarnings(warnings []string, fatalPresent bool) string {
	if len(warnings) == 0 {
		return ""
	}
	label := "The core printed only warnings, which are not errors:"
	if fatalPresent {
		label = "Warnings printed by the core (these are not the cause of the failure):"
	}
	lines := []string{label}
	shown := warnings
	if len(shown) > coreWarningsShown {
		shown = shown[:coreWarningsShown]
	}
	for _, warning := range shown {
		lines = append(lines, "  - "+limitRunes(warning, coreWarningMaxRunes))
	}
	if extra := len(warnings) - len(shown); extra > 0 {
		lines = append(lines, fmt.Sprintf("  - (%d more warning(s) not shown)", extra))
	}
	return strings.Join(lines, "\n")
}

func (c coreOutput) describe(status string) string {
	var parts []string
	switch {
	case len(c.fatal) > 0:
		for _, line := range c.fatal {
			parts = append(parts, formatFatalLine(line))
		}
	case len(c.other) > 0:
		shown := c.other
		if len(shown) > coreOtherLinesShown {
			shown = shown[len(shown)-coreOtherLinesShown:]
		}
		for _, line := range shown {
			parts = append(parts, limitRunes(line, coreOtherLineMaxRunes))
		}
	default:
		message := "the core exited with an error status but printed no error message"
		if status != "" {
			message = fmt.Sprintf("the core exited with an error status (%s) but printed no error message", status)
		}
		parts = append(parts, message)
	}
	if warnings := formatWarnings(c.warnings, len(c.fatal) > 0); warnings != "" {
		parts = append(parts, warnings)
	}
	return strings.Join(parts, "\n")
}

func (c coreOutput) inline() string {
	switch {
	case len(c.fatal) > 0:
		lines := make([]string, len(c.fatal))
		for i, line := range c.fatal {
			lines[i] = limitKeepingEnd(stripFailedToStart(line), coreFatalMaxRunes, coreFatalHeadRunes)
		}
		return strings.Join(lines, " | ")
	case len(c.other) > 0:
		shown := c.other
		if len(shown) > coreOtherLinesShown {
			shown = shown[len(shown)-coreOtherLinesShown:]
		}
		for i, line := range shown {
			shown[i] = limitRunes(line, coreOtherLineMaxRunes)
		}
		return strings.Join(shown, " | ")
	}
	if len(c.warnings) > 0 {
		return "core exited during startup (only warnings were printed)"
	}
	return "core exited during startup"
}

func (c coreOutput) startupDetail() string {
	if len(c.fatal) == 0 && len(c.other) == 0 {
		return ""
	}
	return c.inline()
}

func summarizeCoreOutput(out string) string {
	return parseCoreOutput(out, nil).describe("")
}

func urlErrorReason(err error) error {
	var urlErr *url.Error
	if errors.As(err, &urlErr) {
		return urlErr.Err
	}
	return err
}