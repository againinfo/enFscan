package portfinger

import (
	"regexp"
	"testing"
)

/*
match_engine_test.go -


1. MatchPattern -
2.  -
3.  - nil


- getMatch/getSoftMatch - probe
*/

// =============================================================================
// MatchPattern
// =============================================================================

// TestMatchPattern_BasicMatching
func TestMatchPattern_BasicMatching(t *testing.T) {
	tests := []struct {
		name     string
		pattern  string
		response []byte
		expected bool
	}{
		{
			name:     "SSH",
			pattern:  `SSH-[\d.]+-(.*)`,
			response: []byte("SSH-2.0-OpenSSH_8.0"),
			expected: true,
		},
		{
			name:     "HTTP",
			pattern:  `HTTP/1\.[01] (\d{3})`,
			response: []byte("HTTP/1.1 200 OK"),
			expected: true,
		},
		{
			name:     "",
			pattern:  `SSH-`,
			response: []byte("HTTP/1.1 200 OK"),
			expected: false,
		},
		{
			name:     "",
			pattern:  `.*`,
			response: []byte{},
			expected: true, // .*
		},
		{
			name:     "",
			pattern:  `^\x00\x01`,
			response: []byte{0x00, 0x01, 0x02, 0x03},
			expected: true,
		},
		{
			name:     "MySQL",
			pattern:  `^\x00\x00\x00\x0a([\d.]+)`,
			response: []byte("\x00\x00\x00\x0a5.7.33\x00"),
			expected: true,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			compiled, err := regexp.Compile(tt.pattern)
			if err != nil {
				t.Fatalf(": %v", err)
			}

			m := &Match{
				PatternCompiled: compiled,
			}

			result := m.MatchPattern(tt.response)
			if result != tt.expected {
				t.Errorf("MatchPattern() = %v,  %v", result, tt.expected)
			}
		})
	}
}

// TestMatchPattern_SubgroupExtraction
func TestMatchPattern_SubgroupExtraction(t *testing.T) {
	tests := []struct {
		name          string
		pattern       string
		response      []byte
		expectedItems []string
	}{
		{
			name:          "SSH",
			pattern:       `SSH-[\d.]+-(.*)`,
			response:      []byte("SSH-2.0-OpenSSH_8.0"),
			expectedItems: []string{"OpenSSH_8.0"},
		},
		{
			name:          "HTTP",
			pattern:       `HTTP/1\.[01] (\d{3}) (.*)`,
			response:      []byte("HTTP/1.1 200 OK"),
			expectedItems: []string{"200", "OK"},
		},
		{
			name:          "",
			pattern:       `(\w+)://([^:/]+):?(\d*)`,
			response:      []byte("https://example.com:443"),
			expectedItems: []string{"https", "example.com", "443"},
		},
		{
			name:          "",
			pattern:       `SSH-2\.0`,
			response:      []byte("SSH-2.0-OpenSSH"),
			expectedItems: nil, // nil
		},
		{
			name:          "",
			pattern:       `HTTP/(\d+)\.(\d+)`,
			response:      []byte("HTTP/1.1 200 OK"),
			expectedItems: []string{"1", "1"},
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			compiled, err := regexp.Compile(tt.pattern)
			if err != nil {
				t.Fatalf(": %v", err)
			}

			m := &Match{
				PatternCompiled: compiled,
			}

			matched := m.MatchPattern(tt.response)
			if !matched {
				t.Fatal("")
			}

			//
			if tt.expectedItems == nil {
				if len(m.FoundItems) != 0 {
					t.Errorf("FoundItems  %v", m.FoundItems)
				}
				return
			}

			if len(m.FoundItems) != len(tt.expectedItems) {
				t.Fatalf("FoundItems  = %d,  %d",
					len(m.FoundItems), len(tt.expectedItems))
			}

			for i, expected := range tt.expectedItems {
				if m.FoundItems[i] != expected {
					t.Errorf("FoundItems[%d] = %q,  %q",
						i, m.FoundItems[i], expected)
				}
			}
		})
	}
}

// TestMatchPattern_NilCompiler nil
//
// PatternCompilednil
func TestMatchPattern_NilCompiler(t *testing.T) {
	m := &Match{
		PatternCompiled: nil,
	}

	result := m.MatchPattern([]byte("any data"))
	if result {
		t.Error("nilfalse")
	}
}

// TestMatchPattern_RealWorldServices
func TestMatchPattern_RealWorldServices(t *testing.T) {
	tests := []struct {
		name            string
		pattern         string
		response        []byte
		expectedService string
		expectMatch     bool
	}{
		{
			name:            "OpenSSH",
			pattern:         `SSH-2\.0-OpenSSH[_\d\.p]+`,
			response:        []byte("SSH-2.0-OpenSSH_8.0p1 Ubuntu-6ubuntu0.1"),
			expectedService: "ssh",
			expectMatch:     true,
		},
		{
			name:            "nginx",
			pattern:         `Server: nginx/?([\d.]+)?`,
			response:        []byte("HTTP/1.1 200 OK\r\nServer: nginx/1.18.0\r\n"),
			expectedService: "http",
			expectMatch:     true,
		},
		{
			name:            "Redis",
			pattern:         `-ERR wrong number of arguments`,
			response:        []byte("-ERR wrong number of arguments for 'get' command\r\n"),
			expectedService: "redis",
			expectMatch:     true,
		},
		{
			name:            "MySQL",
			pattern:         `mysql_native_password`,
			response:        []byte("\x00\x00\x00\x0a5.7.33\x00...mysql_native_password\x00"),
			expectedService: "mysql",
			expectMatch:     true,
		},
		{
			name:            "FTP-220",
			pattern:         `^220[\s-]`,
			response:        []byte("220 (vsFTPd 3.0.3)\r\n"),
			expectedService: "ftp",
			expectMatch:     true,
		},
		{
			name:            "SMTP-220",
			pattern:         `^220.*SMTP`,
			response:        []byte("220 mail.example.com ESMTP Postfix\r\n"),
			expectedService: "smtp",
			expectMatch:     true,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			compiled, err := regexp.Compile(tt.pattern)
			if err != nil {
				t.Fatalf(": %v", err)
			}

			m := &Match{
				Service:         tt.expectedService,
				PatternCompiled: compiled,
			}

			result := m.MatchPattern(tt.response)
			if result != tt.expectMatch {
				t.Errorf(" %s :  %v,  %v",
					tt.expectedService, tt.expectMatch, result)
			}
		})
	}
}

// TestMatchPattern_FoundItemsReset FoundItems
func TestMatchPattern_FoundItemsReset(t *testing.T) {
	compiled, _ := regexp.Compile(`SSH-(\d+)\.(\d+)-(.*)`)

	m := &Match{
		PatternCompiled: compiled,
	}

	//
	m.MatchPattern([]byte("SSH-2.0-OpenSSH_8.0"))
	firstItems := make([]string, len(m.FoundItems))
	copy(firstItems, m.FoundItems)

	//
	m.MatchPattern([]byte("SSH-1.99-Dropbear"))

	// FoundItems
	if len(m.FoundItems) < 1 {
		t.Fatal("FoundItems")
	}

	if m.FoundItems[2] == "OpenSSH_8.0" {
		t.Error("FoundItems ")
	}

	if m.FoundItems[2] != "Dropbear" {
		t.Errorf("FoundItems[2] = %q,  Dropbear", m.FoundItems[2])
	}
}

// =============================================================================
// Match
// =============================================================================

// TestMatch_IsSoftFlag
func TestMatch_IsSoftFlag(t *testing.T) {
	hardMatch := Match{IsSoft: false}
	softMatch := Match{IsSoft: true}

	if hardMatch.IsSoft {
		t.Error("IsSoftfalse")
	}

	if !softMatch.IsSoft {
		t.Error("IsSofttrue")
	}
}

// =============================================================================
//
// =============================================================================

// TestMatchPattern_LargeResponse
func TestMatchPattern_LargeResponse(t *testing.T) {
	compiled, _ := regexp.Compile(`needle`)

	m := &Match{
		PatternCompiled: compiled,
	}

	// 100KB
	largeData := make([]byte, 100*1024)
	for i := range largeData {
		largeData[i] = 'x'
	}
	copy(largeData[50*1024:], []byte("needle"))

	result := m.MatchPattern(largeData)
	if !result {
		t.Error("")
	}
}

// TestMatchPattern_BinaryData
func TestMatchPattern_BinaryData(t *testing.T) {
	//
	compiled, _ := regexp.Compile(`SMB`)

	m := &Match{
		PatternCompiled: compiled,
	}

	// SMB "SMB"
	smbResponse := []byte{0x00, 0x00, 0x00, 0x45, 0xff, 'S', 'M', 'B', 0x00}

	result := m.MatchPattern(smbResponse)
	if !result {
		t.Error("SMB")
	}

	// SMB
	compiled2, _ := regexp.Compile(`SMBr`)
	m2 := &Match{PatternCompiled: compiled2}
	smb2Response := []byte("SMBr\x00\x00\x00\x00")
	result2 := m2.MatchPattern(smb2Response)
	if !result2 {
		t.Error("SMBr")
	}
}

// TestMatchPattern_UnicodeResponse Latin-1
func TestMatchPattern_UnicodeResponse(t *testing.T) {
	// bytesToLatin1String  Latin-1
	// UTF-8
	raw := []byte("HTTP/1.1 200 OK\r\nServer: test-srv\r\n")
	compiled, _ := regexp.Compile(`test-srv`)

	m := &Match{
		PatternCompiled: compiled,
	}

	result := m.MatchPattern(raw)
	if !result {
		t.Error("Latin-1")
	}
}
