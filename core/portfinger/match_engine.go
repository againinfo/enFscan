package portfinger

import (
	"fmt"
	"regexp"
	"strings"
)

// BytesToRegexSafeString  Go regexp
//
//	\x{NN}
func BytesToRegexSafeString(b []byte) string {
	var result strings.Builder
	for _, c := range b {
		if c < 32 || c >= 128 {
			//  \x{NN}
			result.WriteString(fmt.Sprintf("\\x{%02x}", c))
		} else {
			result.WriteByte(c)
		}
	}
	return result.String()
}

// bytesToLatin1String  Latin-1
//
//	Unicode  U+0000-U+00FF
//	\x{NN}
func bytesToLatin1String(b []byte) string {
	runes := make([]rune, len(b))
	for i, c := range b {
		runes[i] = rune(c)
	}
	return string(runes)
}

// parseMatchDirective match/softmatch
func (p *Probe) parseMatchDirective(data, prefix string, isSoft bool) (Match, error) {
	match := Match{IsSoft: isSoft}

	//
	matchText := data[len(prefix)+1:]
	directive := p.getDirectiveSyntax(matchText)

	// pattern
	textSplited := strings.Split(directive.DirectiveStr, directive.Delimiter)
	if len(textSplited) == 0 {
		return match, fmt.Errorf("%s", prefix)
	}

	pattern := textSplited[0]
	versionInfo := strings.Join(textSplited[1:], "")

	// versionInfo  "flags p/product/ v/version/ ..."
	// flags ( sisi)
	//  flags
	if idx := strings.Index(versionInfo, " "); idx != -1 {
		versionInfo = versionInfo[idx:]
	}

	//
	patternUnescaped, decodeErr := DecodePattern(pattern)
	if decodeErr != nil {
		return match, decodeErr
	}

	//  Go regexp
	safePattern := BytesToRegexSafeString(patternUnescaped)
	patternCompiled, compileErr := regexp.Compile(safePattern)
	if compileErr != nil {
		return match, compileErr
	}

	match.Service = directive.DirectiveName
	match.Pattern = pattern
	match.PatternCompiled = patternCompiled
	match.VersionInfo = versionInfo

	return match, nil
}

// getMatch match
func (p *Probe) getMatch(data string) (Match, error) {
	return p.parseMatchDirective(data, "match", false)
}

// getSoftMatch softmatch
func (p *Probe) getSoftMatch(data string) (Match, error) {
	return p.parseMatchDirective(data, "softmatch", true)
}

// MatchPattern
func (m *Match) MatchPattern(response []byte) bool {
	if m.PatternCompiled == nil {
		return false
	}

	//  Latin-1  Unicode
	//  \x{NN}
	latin1Response := bytesToLatin1String(response)
	matched := m.PatternCompiled.MatchString(latin1Response)
	if matched {
		//
		submatches := m.PatternCompiled.FindStringSubmatch(latin1Response)
		if len(submatches) > 1 {
			m.FoundItems = submatches[1:] //
		}
	}

	return matched
}
