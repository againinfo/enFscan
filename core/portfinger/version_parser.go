package portfinger

import (
	"regexp"
	"strconv"
	"strings"
)

var (
	whitespaceRegex = regexp.MustCompile(`\s+`)

	//  -
	fieldRegexes = map[string][]*regexp.Regexp{
		" p": {regexp.MustCompile(` p/([^/]*)/`), regexp.MustCompile(` p\|([^|]*)\|`)},
		" v": {regexp.MustCompile(` v/([^/]*)/`), regexp.MustCompile(` v\|([^|]*)\|`)},
		" i": {regexp.MustCompile(` i/([^/]*)/`), regexp.MustCompile(` i\|([^|]*)\|`)},
		" h": {regexp.MustCompile(` h/([^/]*)/`), regexp.MustCompile(` h\|([^|]*)\|`)},
		" o": {regexp.MustCompile(` o/([^/]*)/`), regexp.MustCompile(` o\|([^|]*)\|`)},
		" d": {regexp.MustCompile(` d/([^/]*)/`), regexp.MustCompile(` d\|([^|]*)\|`)},
	}

	// CPE
	cpeRegexSlash = regexp.MustCompile(`cpe:/([^/]*)`)
	cpeRegexPipe  = regexp.MustCompile(`cpe:\|([^|]*)`)
)

// ParseVersionInfo
func (m *Match) ParseVersionInfo(response []byte) Extras {
	var extras = Extras{}

	//  $1, $2
	versionInfo := m.VersionInfo
	if len(m.FoundItems) > 0 {
		replacements := make([]string, 0, len(m.FoundItems)*2)
		for i, value := range m.FoundItems {
			replacements = append(replacements, "$"+strconv.Itoa(i+1), value)
		}
		versionInfo = strings.NewReplacer(replacements...).Replace(versionInfo)
	}

	//  -
	parseField := func(field string) string {
		regexes, ok := fieldRegexes[field]
		if !ok || !strings.Contains(versionInfo, field) {
			return ""
		}
		for _, regex := range regexes {
			if matches := regex.FindStringSubmatch(versionInfo); len(matches) > 1 {
				return matches[1]
			}
		}
		return ""
	}

	//
	extras.VendorProduct = parseField(" p")
	extras.Version = parseField(" v")
	extras.Info = parseField(" i")
	extras.Hostname = parseField(" h")
	extras.OperatingSystem = parseField(" o")
	extras.DeviceType = parseField(" d")

	// CPE -
	if strings.Contains(versionInfo, " cpe:/") || strings.Contains(versionInfo, " cpe:|") {
		for _, regex := range []*regexp.Regexp{cpeRegexSlash, cpeRegexPipe} {
			if matches := regex.FindStringSubmatch(versionInfo); len(matches) > 1 {
				extras.CPE = matches[1]
				break
			}
		}
	}

	return extras
}

// ToMap  Extras  map[string]string
func (e *Extras) ToMap() map[string]string {
	result := make(map[string]string)

	//
	fields := map[string]string{
		"vendor_product": e.VendorProduct,
		"version":        e.Version,
		"info":           e.Info,
		"hostname":       e.Hostname,
		"os":             e.OperatingSystem,
		"device_type":    e.DeviceType,
		"cpe":            e.CPE,
	}

	// map
	for key, value := range fields {
		if value != "" {
			result[key] = value
		}
	}

	return result
}

// TrimBanner
func TrimBanner(banner string) string {
	//
	banner = strings.TrimSpace(banner)

	//
	var result strings.Builder
	for _, r := range banner {
		if r >= 32 && r <= 126 { // ASCII
			result.WriteRune(r)
		} else if r == '\n' || r == '\t' { //
			result.WriteRune(r)
		} else {
			result.WriteRune(' ') //
		}
	}

	//
	resultStr := result.String()
	resultStr = whitespaceRegex.ReplaceAllString(resultStr, " ")

	return strings.TrimSpace(resultStr)
}
