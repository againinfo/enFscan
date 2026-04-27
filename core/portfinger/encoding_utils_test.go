package portfinger

import (
	"bytes"
	"testing"
)

// TestDecodePattern nmap
func TestDecodePattern(t *testing.T) {
	tests := []struct {
		name     string
		input    string
		expected []byte
	}{
		{
			name:     "-",
			input:    `\x48`,
			expected: []byte{0x48}, // 'H'
		},
		{
			name:     "-",
			input:    `\x48\x65\x6c\x6c\x6f`,
			expected: []byte{0x48, 0x65, 0x6c, 0x6c, 0x6f}, // "Hello"
		},
		{
			name:     "-",
			input:    `\n`,
			expected: []byte{'\n'},
		},
		{
			name:     "-",
			input:    `\r`,
			expected: []byte{'\r'},
		},
		{
			name:     "-",
			input:    `\t`,
			expected: []byte{'\t'},
		},
		{
			name:     "-",
			input:    `\a`,
			expected: []byte{'\a'},
		},
		{
			name:     "-",
			input:    `\f`,
			expected: []byte{'\f'},
		},
		{
			name:     "-",
			input:    `\v`,
			expected: []byte{'\v'},
		},
		{
			name:     "-",
			input:    `\\`,
			expected: []byte{'\\'},
		},
		{
			name:     "-",
			input:    `\101`,
			expected: []byte{0101}, // 'A' (65)
		},
		{
			name:     "-",
			input:    `\72`,
			expected: []byte{072}, // ':' (58)
		},
		{
			name:     "-",
			input:    `\7`,
			expected: []byte{7},
		},
		{
			name:     "-nmap GET",
			input:    `GET / HTTP/1.0\r\n\r\n`,
			expected: []byte("GET / HTTP/1.0\r\n\r\n"),
		},
		{
			name:     "-+",
			input:    `\x48ello`,
			expected: []byte("Hello"),
		},
		{
			name:     "",
			input:    `Hello World`,
			expected: []byte("Hello World"),
		},
		{
			name:     "",
			input:    ``,
			expected: []byte{},
		},
		{
			name:     "nmap",
			input:    `\x00\x00\x00\x01\x02\x03`,
			expected: []byte{0x00, 0x00, 0x00, 0x01, 0x02, 0x03},
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			result, err := DecodePattern(tt.input)
			if err != nil {
				t.Fatalf("DecodePattern()  = %v", err)
			}
			if !bytes.Equal(result, tt.expected) {
				t.Errorf("DecodePattern() = %v (%q),  %v (%q)",
					result, string(result), tt.expected, string(tt.expected))
			}
		})
	}
}

// TestDecodePattern_InvalidHex
func TestDecodePattern_InvalidHex(t *testing.T) {
	tests := []struct {
		name  string
		input string
	}{
		{
			name:  "-\\x",
			input: `\x`,
		},
		{
			name:  "-",
			input: `\xA`,
		},
		{
			name:  "",
			input: `\xGH`,
		},
		{
			name:  "",
			input: `Hello\x`,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			result, err := DecodePattern(tt.input)
			//
			if err != nil {
				t.Errorf("DecodePattern() : %v", err)
			}
			// panic
			if result == nil {
				t.Error("DecodePattern()  nil")
			}
		})
	}
}

// TestDecodePattern_OctalEdgeCases
func TestDecodePattern_OctalEdgeCases(t *testing.T) {
	tests := []struct {
		name     string
		input    string
		expected []byte
	}{
		{
			name:     "int8-127",
			input:    `\177`,
			expected: []byte{0177}, // 127, int8
		},
		{
			name:     "",
			input:    `\0`,
			expected: []byte{0},
		},
		{
			name:     "",
			input:    `\101\102\103`,
			expected: []byte{'A', 'B', 'C'},
		},
		{
			name:     "",
			input:    `\1018`,
			expected: []byte{0101, '8'}, // 'A' + '8'
		},
		{
			name:     "-255",
			input:    `\377`,
			expected: []byte{0xFF}, // 255,
		},
		{
			name:     "255-",
			input:    `\777`,
			expected: []byte{'\\', '7', '7', '7'}, //
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			result, err := DecodePattern(tt.input)
			if err != nil {
				t.Fatalf("DecodePattern()  = %v", err)
			}
			if !bytes.Equal(result, tt.expected) {
				t.Errorf("DecodePattern() = %v,  %v", result, tt.expected)
			}
		})
	}
}

// TestDecodeData DecodeData
func TestDecodeData(t *testing.T) {
	tests := []struct {
		name     string
		input    string
		expected []byte
	}{
		{
			name:     "",
			input:    `"Hello"`,
			expected: []byte("Hello"),
		},
		{
			name:     "",
			input:    `'World'`,
			expected: []byte("World"),
		},
		{
			name:     "+",
			input:    `"\x48\x65\x6c\x6c\x6f"`,
			expected: []byte("Hello"),
		},
		{
			name:     "",
			input:    `Hello`,
			expected: []byte("Hello"),
		},
		{
			name:     "",
			input:    `"Hello`,
			expected: []byte("Hello"),
		},
		{
			name:     "",
			input:    `Hello"`,
			expected: []byte("Hello"),
		},
		{
			name:     "-",
			input:    `""`,
			expected: []byte{},
		},
		{
			name:     "nmap",
			input:    `"GET / HTTP/1.0\r\n\r\n"`,
			expected: []byte("GET / HTTP/1.0\r\n\r\n"),
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			result, err := DecodeData(tt.input)
			if err != nil {
				t.Fatalf("DecodeData()  = %v", err)
			}
			if !bytes.Equal(result, tt.expected) {
				t.Errorf("DecodeData() = %v (%q),  %v (%q)",
					result, string(result), tt.expected, string(tt.expected))
			}
		})
	}
}

// TestIsValidHex
func TestIsValidHex(t *testing.T) {
	tests := []struct {
		name     string
		input    string
		expected bool
	}{
		{"-", "12", true},
		{"-", "ab", true},
		{"-", "AB", true},
		{"-", "3F", true},
		{"-0", "00", true},
		{"-F", "FF", true},
		{"-", "A", false},
		{"-", "ABC", false},
		{"-", "", false},
		{"-G", "AG", false},
		{"-", "A@", false},
		{"-", "A ", false},
		{"-", "", false},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			result := isValidHex(tt.input)
			if result != tt.expected {
				t.Errorf("isValidHex(%q) = %v,  %v", tt.input, result, tt.expected)
			}
		})
	}
}

// TestDecodePattern_RealWorldNmapData nmap
func TestDecodePattern_RealWorldNmapData(t *testing.T) {
	tests := []struct {
		name  string
		input string
		desc  string
	}{
		{
			name:  "HTTP GET",
			input: `GET / HTTP/1.0\r\n\r\n`,
			desc:  "nmap HTTP",
		},
		{
			name:  "SSH",
			input: `SSH-2.0-OpenSSH_8.0\r\n`,
			desc:  "SSH",
		},
		{
			name:  "MySQL",
			input: `\x00\x00\x00\x0a5.7.0`,
			desc:  "MySQL",
		},
		{
			name:  "",
			input: `\x00\x01\x02\x03\x04\x05`,
			desc:  "",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			result, err := DecodePattern(tt.input)
			if err != nil {
				t.Errorf("%s : %v", tt.desc, err)
			}
			if len(result) == 0 {
				t.Errorf("%s ", tt.desc)
			}
			t.Logf("%s : %d ", tt.desc, len(result))
		})
	}
}

// BenchmarkDecodePattern DecodePattern
func BenchmarkDecodePattern(b *testing.B) {
	input := `GET / HTTP/1.0\r\n\r\n`
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		_, _ = DecodePattern(input)
	}
}

// BenchmarkDecodePattern_Complex
func BenchmarkDecodePattern_Complex(b *testing.B) {
	input := `\x48\x65\x6c\x6c\x6f\x20\x57\x6f\x72\x6c\x64\r\n`
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		_, _ = DecodePattern(input)
	}
}
