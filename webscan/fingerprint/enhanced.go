package fingerprint

import (
	"crypto/md5" //nolint:gosec
	_ "embed"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"regexp"
	"runtime"
	"sort"
	"strings"
	"sync"
)

//go:embed web_fingerprint_v4.json
var fingerprintHubData []byte

// EnhancedFingerprint FingerprintHub
type EnhancedFingerprint struct {
	ID   string `json:"id"`
	Info struct {
		Name     string                 `json:"name"`
		Author   string                 `json:"author"`
		Tags     string                 `json:"tags"`
		Severity string                 `json:"severity"`
		Metadata map[string]interface{} `json:"metadata"`
	} `json:"info"`
	HTTP []struct {
		Method   string   `json:"method"`
		Path     []string `json:"path"`
		Matchers []struct {
			Type            string   `json:"type"`
			Words           []string `json:"words"`
			Regex           []string `json:"regex"`
			Hash            []string `json:"hash"` // favicon hash
			Part            string   `json:"part"` // header, body
			CaseInsensitive bool     `json:"case-insensitive"`
			Condition       string   `json:"condition"` // and, or
		} `json:"matchers"`
	} `json:"http"`
}

// EnhancedFingerprintDB
type EnhancedFingerprintDB struct {
	Fingerprints []*EnhancedFingerprint
	//
	regexCache   map[string]*regexp.Regexp
	regexCacheMu sync.RWMutex // regexCache
}

var (
	enhancedDB     *EnhancedFingerprintDB
	enhancedDBOnce sync.Once //
)

// LoadEnhancedFingerprints
func LoadEnhancedFingerprints() error {
	var fps []*EnhancedFingerprint
	if err := json.Unmarshal(fingerprintHubData, &fps); err != nil {
		return fmt.Errorf(": %w", err)
	}

	enhancedDB = &EnhancedFingerprintDB{
		Fingerprints: fps,
		regexCache:   make(map[string]*regexp.Regexp),
	}

	return nil
}

// fingerprintMatch
type fingerprintMatch struct {
	Name     string
	Priority int //
}

// MatchEnhancedFingerprints
func MatchEnhancedFingerprints(body []byte, headers string, favicon FaviconHashes) []string {
	//  sync.Once
	enhancedDBOnce.Do(func() {
		_ = LoadEnhancedFingerprints() // enhancedDB  nil  nil
	})

	if enhancedDB == nil || len(enhancedDB.Fingerprints) == 0 {
		return nil
	}

	bodyStr := string(body)
	fingerprints := enhancedDB.Fingerprints
	total := len(fingerprints)

	//  CPU
	workers := runtime.NumCPU()
	if workers > total {
		workers = total
	}
	if workers < 1 {
		workers = 1
	}

	//  worker
	chunkSize := (total + workers - 1) / workers

	//  channel
	resultCh := make(chan fingerprintMatch, total)
	var wg sync.WaitGroup

	//  worker
	for i := 0; i < workers; i++ {
		start := i * chunkSize
		end := start + chunkSize
		if end > total {
			end = total
		}
		if start >= total {
			break
		}

		wg.Add(1)
		go func(fps []*EnhancedFingerprint) {
			defer wg.Done()
			for _, fp := range fps {
				if len(fp.HTTP) == 0 {
					continue
				}
				httpRule := fp.HTTP[0]
				for _, matcher := range httpRule.Matchers {
					if matchMatcher(matcher, bodyStr, headers, favicon, enhancedDB.regexCache) {
						resultCh <- fingerprintMatch{
							Name:     fp.Info.Name,
							Priority: calcPriority(fp, matcher.Type),
						}
						break
					}
				}
			}
		}(fingerprints[start:end])
	}

	//  worker  channel
	go func() {
		wg.Wait()
		close(resultCh)
	}()

	//
	var matches []fingerprintMatch
	for m := range resultCh {
		matches = append(matches, m)
	}

	//
	sort.Slice(matches, func(i, j int) bool {
		if matches[i].Priority != matches[j].Priority {
			return matches[i].Priority > matches[j].Priority
		}
		return matches[i].Name < matches[j].Name //
	})

	//
	result := make([]string, len(matches))
	for i, m := range matches {
		result[i] = m.Name
	}

	return result
}

// calcPriority
func calcPriority(fp *EnhancedFingerprint, matcherType string) int {
	priority := 0

	// favicon
	switch matcherType {
	case "favicon":
		priority += 100
	case "regex":
		priority += 50
	case "word":
		priority += 30
	}

	// verified
	if fp.Info.Metadata != nil {
		if verified, ok := fp.Info.Metadata["verified"].(bool); ok && verified {
			priority += 20
		}
	}

	return priority
}

// matchMatcher matcher
func matchMatcher(matcher struct {
	Type            string   `json:"type"`
	Words           []string `json:"words"`
	Regex           []string `json:"regex"`
	Hash            []string `json:"hash"`
	Part            string   `json:"part"`
	CaseInsensitive bool     `json:"case-insensitive"`
	Condition       string   `json:"condition"`
}, body, headers string, favicon FaviconHashes, regexCache map[string]*regexp.Regexp) bool {

	switch matcher.Type {
	case "word":
		return matchWords(matcher, body, headers)
	case "regex":
		return matchRegex(matcher, body, headers, regexCache)
	case "favicon":
		return matchFavicon(matcher, favicon)
	default:
		return false
	}
}

// matchWords
func matchWords(matcher struct {
	Type            string   `json:"type"`
	Words           []string `json:"words"`
	Regex           []string `json:"regex"`
	Hash            []string `json:"hash"`
	Part            string   `json:"part"`
	CaseInsensitive bool     `json:"case-insensitive"`
	Condition       string   `json:"condition"`
}, body, headers string) bool {

	//
	target := body
	if matcher.Part == "header" {
		target = headers
	}

	//
	searchWords := matcher.Words
	if matcher.CaseInsensitive {
		target = strings.ToLower(target)
		searchWords = make([]string, len(matcher.Words))
		for i, w := range matcher.Words {
			searchWords[i] = strings.ToLower(w)
		}
	}

	// conditionor
	isAnd := matcher.Condition == "and"
	matchCount := 0

	for _, searchWord := range searchWords {
		if strings.Contains(target, searchWord) {
			if !isAnd {
				// OR
				return true
			}
			matchCount++
		} else if isAnd {
			// AND
			return false
		}
	}

	// AND
	return isAnd && matchCount == len(matcher.Words)
}

// matchRegex
func matchRegex(matcher struct {
	Type            string   `json:"type"`
	Words           []string `json:"words"`
	Regex           []string `json:"regex"`
	Hash            []string `json:"hash"`
	Part            string   `json:"part"`
	CaseInsensitive bool     `json:"case-insensitive"`
	Condition       string   `json:"condition"`
}, body, headers string, regexCache map[string]*regexp.Regexp) bool {

	//
	target := body
	if matcher.Part == "header" {
		target = headers
	}

	// conditionor
	isAnd := matcher.Condition == "and"

	for _, pattern := range matcher.Regex {
		//
		var re *regexp.Regexp

		//
		enhancedDB.regexCacheMu.RLock()
		re, exists := regexCache[pattern]
		enhancedDB.regexCacheMu.RUnlock()

		if !exists {
			//
			enhancedDB.regexCacheMu.Lock()
			// Double-checkgoroutine
			re, exists = regexCache[pattern]
			if !exists {
				var err error
				if matcher.CaseInsensitive {
					re, err = regexp.Compile("(?i)" + pattern)
				} else {
					re, err = regexp.Compile(pattern)
				}
				if err != nil {
					enhancedDB.regexCacheMu.Unlock()
					continue
				}
				regexCache[pattern] = re
			}
			enhancedDB.regexCacheMu.Unlock()
		}

		//  re  nil nil panic
		if re != nil && re.MatchString(target) {
			if !isAnd {
				return true
			}
		} else if isAnd {
			return false
		}
	}

	// AND
	return isAnd && len(matcher.Regex) > 0
}

// matchFavicon favicon hash mmh3  MD5
func matchFavicon(matcher struct {
	Type            string   `json:"type"`
	Words           []string `json:"words"`
	Regex           []string `json:"regex"`
	Hash            []string `json:"hash"`
	Part            string   `json:"part"`
	CaseInsensitive bool     `json:"case-insensitive"`
	Condition       string   `json:"condition"`
}, favicon FaviconHashes) bool {

	if favicon.MMH3 == "" && favicon.MD5 == "" {
		return false
	}

	for _, hash := range matcher.Hash {
		//  mmh3 MD5
		if hash == favicon.MMH3 || hash == favicon.MD5 {
			return true
		}
	}

	return false
}

// FaviconHashes  mmh3  MD5  hash
type FaviconHashes struct {
	MMH3 string // Shodan/FOFA : 32
	MD5  string //  MD5
}

// VersionInfo
type VersionInfo struct {
	Name    string //
	Version string //
}

var versionExtractors = []struct {
	pattern *regexp.Regexp
	name    string //
}{
	// Server header: nginx/1.18.0, Apache/2.4.41, IIS/10.0
	{regexp.MustCompile(`(?i)(?:^|[\s,])(?P<name>nginx|apache|iis|lighttpd|openresty|tengine)[/\s]?(?P<ver>[\d.]+)`), ""},

	// X-Powered-By: PHP/7.4.3, ASP.NET/4.0
	{regexp.MustCompile(`(?i)(?:x-powered-by[:\s]*)?(?P<name>php|asp\.net|express|servlet)[/\s]?(?P<ver>[\d.]+)`), ""},

	// Generator meta: WordPress 6.0, Drupal 9.0
	{regexp.MustCompile(`(?i)(?:generator|powered[\s-]*by)["\s:]*(?P<name>wordpress|drupal|joomla|typo3|hugo|jekyll|ghost)[\s/]*(?P<ver>[\d.]+)?`), ""},

	// jQuery/Vue/React
	{regexp.MustCompile(`(?i)(?P<name>jquery|vue|react|angular)[\s./-]*(?:v|version)?[\s]*(?P<ver>\d+(?:\.\d+)+)`), ""},

	//  version=  ver=
	{regexp.MustCompile(`(?i)(?P<name>[a-z][\w-]*?)[\s_-]*(?:version|ver)[=:\s"']*(?P<ver>[\d]+(?:\.[\d]+)+)`), ""},

	// Tomcat, WebLogic, WebSphere
	{regexp.MustCompile(`(?i)(?P<name>tomcat|weblogic|websphere|jetty|jboss|wildfly)[/\s-]*(?P<ver>[\d.]+)`), ""},

	//
	{regexp.MustCompile(`(?i)(?P<name>mysql|mariadb|postgresql|mongodb|redis|elasticsearch)[/\s-]*(?P<ver>[\d.]+)`), ""},

	// OpenSSL, OpenSSH
	{regexp.MustCompile(`(?i)(?P<name>openssl|openssh)[/\s-]*(?P<ver>[\d.]+[a-z]?)`), ""},
}

// ExtractVersions  HTTP
func ExtractVersions(body string, headers string) []VersionInfo {
	content := headers + "\n" + body
	var results []VersionInfo
	seen := make(map[string]struct{})

	for _, extractor := range versionExtractors {
		matches := extractor.pattern.FindAllStringSubmatch(content, -1)
		for _, match := range matches {
			var name, version string

			//
			for i, groupName := range extractor.pattern.SubexpNames() {
				if i > 0 && i < len(match) {
					switch groupName {
					case "name":
						name = strings.ToLower(match[i])
					case "ver":
						version = match[i]
					}
				}
			}

			//
			if name == "" || version == "" {
				continue
			}

			key := name + ":" + version
			if _, exists := seen[key]; exists {
				continue
			}
			seen[key] = struct{}{}

			results = append(results, VersionInfo{
				Name:    name,
				Version: version,
			})
		}
	}

	return results
}

// CalculateFaviconHashes  favicon  hash mmh3  MD5
func CalculateFaviconHashes(data []byte) FaviconHashes {
	if len(data) == 0 {
		return FaviconHashes{}
	}

	// mmh3: base64Shodan/FOFA
	b64 := base64.StdEncoding.EncodeToString(data)
	mmh3Hash := mmh3Hash32([]byte(b64))

	// MD5:
	//nolint:gosec
	md5Hash := md5.Sum(data)

	return FaviconHashes{
		MMH3: fmt.Sprintf("%d", mmh3Hash),
		MD5:  fmt.Sprintf("%x", md5Hash),
	}
}

// mmh3Hash32  MurmurHash3 32 hash
func mmh3Hash32(data []byte) int32 {
	const (
		c1   uint32 = 0xcc9e2d51
		c2   uint32 = 0x1b873593
		seed uint32 = 0
	)

	length := len(data)
	nblocks := length / 4
	h1 := seed

	// 4
	for i := 0; i < nblocks; i++ {
		k1 := uint32(data[i*4]) | uint32(data[i*4+1])<<8 |
			uint32(data[i*4+2])<<16 | uint32(data[i*4+3])<<24

		k1 *= c1
		k1 = (k1 << 15) | (k1 >> 17)
		k1 *= c2

		h1 ^= k1
		h1 = (h1 << 13) | (h1 >> 19)
		h1 = h1*5 + 0xe6546b64
	}

	//
	tail := data[nblocks*4:]
	var k1 uint32
	switch len(tail) {
	case 3:
		k1 ^= uint32(tail[2]) << 16
		fallthrough
	case 2:
		k1 ^= uint32(tail[1]) << 8
		fallthrough
	case 1:
		k1 ^= uint32(tail[0])
		k1 *= c1
		k1 = (k1 << 15) | (k1 >> 17)
		k1 *= c2
		h1 ^= k1
	}

	//
	h1 ^= uint32(length)
	h1 ^= h1 >> 16
	h1 *= 0x85ebca6b
	h1 ^= h1 >> 13
	h1 *= 0xc2b2ae35
	h1 ^= h1 >> 16

	return int32(h1)
}
