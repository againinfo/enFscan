package fingerprint

import (
	"testing"
)

/*
enhanced_test.go - Web


1. matchWords - AND/OR
2. matchFavicon - favicon hash
3. CalculateFaviconHash - hash


- MatchEnhancedFingerprints - JSON
- matchRegex - regexCache
*/

// =============================================================================
// matchWords
// =============================================================================

// matcher
func createMatcher(matcherType string, words, regex, hash []string, part, condition string, caseInsensitive bool) struct {
	Type            string   `json:"type"`
	Words           []string `json:"words"`
	Regex           []string `json:"regex"`
	Hash            []string `json:"hash"`
	Part            string   `json:"part"`
	CaseInsensitive bool     `json:"case-insensitive"`
	Condition       string   `json:"condition"`
} {
	return struct {
		Type            string   `json:"type"`
		Words           []string `json:"words"`
		Regex           []string `json:"regex"`
		Hash            []string `json:"hash"`
		Part            string   `json:"part"`
		CaseInsensitive bool     `json:"case-insensitive"`
		Condition       string   `json:"condition"`
	}{
		Type:            matcherType,
		Words:           words,
		Regex:           regex,
		Hash:            hash,
		Part:            part,
		CaseInsensitive: caseInsensitive,
		Condition:       condition,
	}
}

// TestMatchWords_ORCondition OR
func TestMatchWords_ORCondition(t *testing.T) {
	tests := []struct {
		name     string
		words    []string
		body     string
		expected bool
	}{
		{
			name:     "",
			words:    []string{"nginx", "apache", "iis"},
			body:     "Server: nginx/1.18.0",
			expected: true,
		},
		{
			name:     "",
			words:    []string{"nginx", "Apache", "iis"},
			body:     "Apache/2.4.41",
			expected: true,
		},
		{
			name:     "",
			words:    []string{"nginx", "apache", "IIS"},
			body:     "Microsoft-IIS/10.0",
			expected: true,
		},
		{
			name:     "",
			words:    []string{"nginx", "apache", "iis"},
			body:     "lighttpd/1.4.55",
			expected: false,
		},
		{
			name:     "body",
			words:    []string{"nginx"},
			body:     "",
			expected: false,
		},
		{
			name:     "words",
			words:    []string{},
			body:     "nginx",
			expected: false,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			matcher := createMatcher("word", tt.words, nil, nil, "body", "", false)
			result := matchWords(matcher, tt.body, "")
			if result != tt.expected {
				t.Errorf("matchWords() = %v,  %v", result, tt.expected)
			}
		})
	}
}

// TestMatchWords_ANDCondition AND
func TestMatchWords_ANDCondition(t *testing.T) {
	tests := []struct {
		name     string
		words    []string
		body     string
		expected bool
	}{
		{
			name:     "",
			words:    []string{"WordPress", "wp-content", "wp-includes"},
			body:     "<html>WordPress site with wp-content and wp-includes</html>",
			expected: true,
		},
		{
			name:     "",
			words:    []string{"WordPress", "wp-content", "wp-includes"},
			body:     "WordPress site with wp-content",
			expected: false,
		},
		{
			name:     "",
			words:    []string{"WordPress", "wp-content"},
			body:     "Joomla CMS",
			expected: false,
		},
		{
			name:     "",
			words:    []string{"nginx"},
			body:     "nginx/1.18.0",
			expected: true,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			matcher := createMatcher("word", tt.words, nil, nil, "body", "and", false)
			result := matchWords(matcher, tt.body, "")
			if result != tt.expected {
				t.Errorf("matchWords(AND) = %v,  %v", result, tt.expected)
			}
		})
	}
}

// TestMatchWords_CaseInsensitive
func TestMatchWords_CaseInsensitive(t *testing.T) {
	tests := []struct {
		name            string
		words           []string
		body            string
		caseInsensitive bool
		expected        bool
	}{
		{
			name:            "-",
			words:           []string{"WordPress"},
			body:            "WordPress",
			caseInsensitive: false,
			expected:        true,
		},
		{
			name:            "-",
			words:           []string{"WordPress"},
			body:            "wordpress",
			caseInsensitive: false,
			expected:        false,
		},
		{
			name:            "-",
			words:           []string{"wordpress"},
			body:            "WORDPRESS",
			caseInsensitive: true,
			expected:        true,
		},
		{
			name:            "-",
			words:           []string{"WoRdPrEsS"},
			body:            "wordpress site",
			caseInsensitive: true,
			expected:        true,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			matcher := createMatcher("word", tt.words, nil, nil, "body", "", tt.caseInsensitive)
			result := matchWords(matcher, tt.body, "")
			if result != tt.expected {
				t.Errorf("matchWords(caseInsensitive=%v) = %v,  %v",
					tt.caseInsensitive, result, tt.expected)
			}
		})
	}
}

// TestMatchWords_HeaderPart header
func TestMatchWords_HeaderPart(t *testing.T) {
	body := "<html>Body content</html>"
	headers := "Server: nginx\r\nX-Powered-By: PHP/7.4"

	tests := []struct {
		name     string
		words    []string
		part     string
		expected bool
	}{
		{
			name:     "header",
			words:    []string{"nginx"},
			part:     "header",
			expected: true,
		},
		{
			name:     "header",
			words:    []string{"apache"},
			part:     "header",
			expected: false,
		},
		{
			name:     "body",
			words:    []string{"Body content"},
			part:     "body",
			expected: true,
		},
		{
			name:     "bodyheader",
			words:    []string{"nginx"},
			part:     "body",
			expected: false,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			matcher := createMatcher("word", tt.words, nil, nil, tt.part, "", false)
			result := matchWords(matcher, body, headers)
			if result != tt.expected {
				t.Errorf("matchWords(part=%s) = %v,  %v",
					tt.part, result, tt.expected)
			}
		})
	}
}

// =============================================================================
// matchFavicon
// =============================================================================

// TestMatchFavicon_Basic favicon hash
func TestMatchFavicon_Basic(t *testing.T) {
	tests := []struct {
		name     string
		hashes   []string
		favicon  FaviconHashes
		expected bool
	}{
		{
			name:     "mmh3",
			hashes:   []string{"1386054408", "def456"},
			favicon:  FaviconHashes{MMH3: "1386054408", MD5: "abc"},
			expected: true,
		},
		{
			name:     "MD5",
			hashes:   []string{"abc123", "e2e2ba13339c2fea220f8b4fa6c32c0d"},
			favicon:  FaviconHashes{MMH3: "123", MD5: "e2e2ba13339c2fea220f8b4fa6c32c0d"},
			expected: true,
		},
		{
			name:     "",
			hashes:   []string{"abc123", "def456"},
			favicon:  FaviconHashes{MMH3: "xyz789", MD5: "111"},
			expected: false,
		},
		{
			name:     "favicon",
			hashes:   []string{"abc123"},
			favicon:  FaviconHashes{},
			expected: false,
		},
		{
			name:     "hashes",
			hashes:   []string{},
			favicon:  FaviconHashes{MMH3: "abc123", MD5: "def"},
			expected: false,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			matcher := createMatcher("favicon", nil, nil, tt.hashes, "", "", false)
			result := matchFavicon(matcher, tt.favicon)
			if result != tt.expected {
				t.Errorf("matchFavicon() = %v,  %v", result, tt.expected)
			}
		})
	}
}

// =============================================================================
// CalculateFaviconHashes
// =============================================================================

// TestCalculateFaviconHashes_Consistency hash
func TestCalculateFaviconHashes_Consistency(t *testing.T) {
	data := []byte("test favicon data")

	hash1 := CalculateFaviconHashes(data)
	hash2 := CalculateFaviconHashes(data)

	if hash1.MMH3 != hash2.MMH3 {
		t.Errorf("mmh3 hash: %s vs %s", hash1.MMH3, hash2.MMH3)
	}
	if hash1.MD5 != hash2.MD5 {
		t.Errorf("MD5 hash: %s vs %s", hash1.MD5, hash2.MD5)
	}
}

// TestCalculateFaviconHashes_Different hash
func TestCalculateFaviconHashes_Different(t *testing.T) {
	data1 := []byte("favicon data 1")
	data2 := []byte("favicon data 2")

	hash1 := CalculateFaviconHashes(data1)
	hash2 := CalculateFaviconHashes(data2)

	if hash1.MMH3 == hash2.MMH3 {
		t.Error("mmh3 hash")
	}
	if hash1.MD5 == hash2.MD5 {
		t.Error("MD5 hash")
	}
}

// TestCalculateFaviconHashes_Empty
func TestCalculateFaviconHashes_Empty(t *testing.T) {
	hash := CalculateFaviconHashes([]byte{})

	if hash.MMH3 != "" || hash.MD5 != "" {
		t.Errorf("FaviconHashes: mmh3=%s, md5=%s", hash.MMH3, hash.MD5)
	}
}

// TestCalculateFaviconHashes_Nil nil
func TestCalculateFaviconHashes_Nil(t *testing.T) {
	hash := CalculateFaviconHashes(nil)

	if hash.MMH3 != "" || hash.MD5 != "" {
		t.Errorf("nilFaviconHashes: mmh3=%s, md5=%s", hash.MMH3, hash.MD5)
	}
}

// TestCalculateFaviconHashes_Format hash
func TestCalculateFaviconHashes_Format(t *testing.T) {
	data := []byte("test data")
	hash := CalculateFaviconHashes(data)

	// mmh3
	if hash.MMH3 == "" {
		t.Error("mmh3 hash")
	}

	// MD532
	if len(hash.MD5) != 32 {
		t.Errorf("MD5 hash32: %d", len(hash.MD5))
	}

	// MD5
	for _, c := range hash.MD5 {
		if (c < '0' || c > '9') && (c < 'a' || c > 'f') {
			t.Errorf("MD5 hash: %c", c)
		}
	}
}

// TestMMH3_KnownValue mmh3
func TestMMH3_KnownValue(t *testing.T) {
	// mmh3
	// mmh3("hello") with seed=0
	result := mmh3Hash32([]byte("hello"))

	// mmh3("hello", seed=0) = 613153351 ()
	expected := int32(613153351)
	if result != expected {
		t.Errorf("mmh3('hello') = %d,  %d", result, expected)
	}
}

// =============================================================================
// matchMatcher
// =============================================================================

// TestMatchMatcher_TypeDispatch
func TestMatchMatcher_TypeDispatch(t *testing.T) {
	// matchRegexregexCachewordfavicon

	tests := []struct {
		name        string
		matcherType string
		expected    bool
	}{
		{
			name:        "word",
			matcherType: "word",
			expected:    true,
		},
		{
			name:        "favicon",
			matcherType: "favicon",
			expected:    true,
		},
		{
			name:        "",
			matcherType: "unknown",
			expected:    false,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			var matcher struct {
				Type            string   `json:"type"`
				Words           []string `json:"words"`
				Regex           []string `json:"regex"`
				Hash            []string `json:"hash"`
				Part            string   `json:"part"`
				CaseInsensitive bool     `json:"case-insensitive"`
				Condition       string   `json:"condition"`
			}

			switch tt.matcherType {
			case "word":
				matcher = createMatcher("word", []string{"nginx"}, nil, nil, "body", "", false)
			case "favicon":
				matcher = createMatcher("favicon", nil, nil, []string{"abc123"}, "", "", false)
			default:
				matcher = createMatcher(tt.matcherType, nil, nil, nil, "", "", false)
			}

			result := matchMatcher(matcher, "nginx server", "Server: nginx", FaviconHashes{MMH3: "abc123", MD5: "def456"}, nil)
			if result != tt.expected {
				t.Errorf("matchMatcher(type=%s) = %v,  %v",
					tt.matcherType, result, tt.expected)
			}
		})
	}
}

// =============================================================================
//
// =============================================================================

// TestMatchWords_SpecialCharacters
func TestMatchWords_SpecialCharacters(t *testing.T) {
	tests := []struct {
		name     string
		words    []string
		body     string
		expected bool
	}{
		{
			name:     "",
			words:    []string{"nginx/1.18.0"},
			body:     "Server: nginx/1.18.0",
			expected: true,
		},
		{
			name:     "",
			words:    []string{"(Ubuntu)"},
			body:     "Apache/2.4.41 (Ubuntu)",
			expected: true,
		},
		{
			name:     "",
			words:    []string{""},
			body:     "<title></title>",
			expected: true,
		},
		{
			name:     "",
			words:    []string{"Content-Type"},
			body:     "Header:\r\nContent-Type: text/html",
			expected: true,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			matcher := createMatcher("word", tt.words, nil, nil, "body", "", false)
			result := matchWords(matcher, tt.body, "")
			if result != tt.expected {
				t.Errorf("matchWords() = %v,  %v", result, tt.expected)
			}
		})
	}
}

// TestMatchWords_LargeBody body
func TestMatchWords_LargeBody(t *testing.T) {
	// 100KBbody
	largeBody := make([]byte, 100*1024)
	for i := range largeBody {
		largeBody[i] = 'x'
	}
	//
	copy(largeBody[50*1024:], []byte("WordPress"))

	matcher := createMatcher("word", []string{"WordPress"}, nil, nil, "body", "", false)
	result := matchWords(matcher, string(largeBody), "")

	if !result {
		t.Error("body")
	}
}

// =============================================================================
//
// =============================================================================

// =============================================================================
//
// =============================================================================

// TestExtractVersions_ServerHeaders  Server
func TestExtractVersions_ServerHeaders(t *testing.T) {
	tests := []struct {
		name     string
		headers  string
		expected map[string]string // name -> version
	}{
		{
			name:     "nginx",
			headers:  "Server: nginx/1.18.0",
			expected: map[string]string{"nginx": "1.18.0"},
		},
		{
			name:     "Apache",
			headers:  "Server: Apache/2.4.41 (Ubuntu)",
			expected: map[string]string{"apache": "2.4.41"},
		},
		{
			name:     "",
			headers:  "Server: nginx/1.18.0\nX-Powered-By: PHP/7.4.3",
			expected: map[string]string{"nginx": "1.18.0", "php": "7.4.3"},
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			results := ExtractVersions("", tt.headers)
			for _, v := range results {
				if expected, ok := tt.expected[v.Name]; ok {
					if v.Version != expected {
						t.Errorf("%s : got %s, want %s", v.Name, v.Version, expected)
					}
				}
			}
		})
	}
}

// TestExtractVersions_BodyContent  body
func TestExtractVersions_BodyContent(t *testing.T) {
	body := `
<!DOCTYPE html>
<html>
<head>
<meta name="generator" content="WordPress 6.0" />
<script src="/js/jquery-3.6.0.min.js"></script>
</head>
<body>Powered by Tomcat/9.0.41</body>
</html>`

	results := ExtractVersions(body, "")

	//
	found := make(map[string]bool)
	for _, v := range results {
		found[v.Name] = true
		t.Logf(": %s %s", v.Name, v.Version)
	}

	// WordPress  jQuery  Tomcat
	if !found["jquery"] && !found["tomcat"] {
		t.Error(" jquery  tomcat ")
	}
}

// TestExtractVersions_Empty
func TestExtractVersions_Empty(t *testing.T) {
	results := ExtractVersions("", "")
	if len(results) != 0 {
		t.Errorf(": %d", len(results))
	}
}

// BenchmarkExtractVersions
func BenchmarkExtractVersions(b *testing.B) {
	headers := "Server: nginx/1.18.0\nX-Powered-By: PHP/8.0.3\n"
	body := `<meta name="generator" content="WordPress 6.0" />`

	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		_ = ExtractVersions(body, headers)
	}
}

// BenchmarkMatchEnhancedFingerprints
func BenchmarkMatchEnhancedFingerprints(b *testing.B) {
	//  HTTP
	body := []byte(`<!DOCTYPE html>
<html>
<head><title>WordPress Site</title></head>
<body>
<meta name="generator" content="WordPress 6.0" />
<link rel="stylesheet" href="/wp-content/themes/flavor/style.css" />
Powered by nginx/1.18.0
</body>
</html>`)
	headers := "Server: nginx/1.18.0\nX-Powered-By: PHP/8.0\n"
	favicon := FaviconHashes{MMH3: "1386054408", MD5: "abc123"}

	//
	_ = MatchEnhancedFingerprints(body, headers, favicon)

	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		_ = MatchEnhancedFingerprints(body, headers, favicon)
	}
}
