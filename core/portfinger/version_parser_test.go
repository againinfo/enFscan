package portfinger

import (
	"strings"
	"testing"
)

/*
version_parser_test.go - Banner

TrimBanner
Banner
  -
  -
  -

"BannerASCIIUnicode
"
*/

// =============================================================================
// TrimBanner - Banner
// =============================================================================

// TestTrimBanner_BasicCases
func TestTrimBanner_BasicCases(t *testing.T) {
	tests := []struct {
		name     string
		input    string
		expected string
	}{
		{
			name:     "-",
			input:    "SSH-2.0-OpenSSH_8.0",
			expected: "SSH-2.0-OpenSSH_8.0",
		},
		{
			name:     "",
			input:    "  SSH-2.0-OpenSSH_8.0  ",
			expected: "SSH-2.0-OpenSSH_8.0",
		},
		{
			name:     "",
			input:    "SSH   2.0   OpenSSH",
			expected: "SSH 2.0 OpenSSH",
		},
		{
			name:     "",
			input:    "",
			expected: "",
		},
		{
			name:     "",
			input:    "     ",
			expected: "",
		},
		{
			name:     "",
			input:    "\t\t\t",
			expected: "",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			result := TrimBanner(tt.input)
			if result != tt.expected {
				t.Errorf("TrimBanner(%q) = %q, want %q",
					tt.input, result, tt.expected)
			}
		})
	}
}

// TestTrimBanner_ControlCharacters
func TestTrimBanner_ControlCharacters(t *testing.T) {
	tests := []struct {
		name     string
		input    string
		expected string
	}{
		{
			name:     "NULL-",
			input:    "SSH\x00-2.0",
			expected: "SSH -2.0",
		},
		{
			name:     "BEL-",
			input:    "SSH\x07-2.0",
			expected: "SSH -2.0",
		},
		{
			name:     "-",
			input:    "SSH\x08-2.0",
			expected: "SSH -2.0",
		},
		{
			name:     "ESC-",
			input:    "SSH\x1b[31m-2.0",
			expected: "SSH [31m-2.0", // ESC[31m
		},
		{
			name:     "DEL-",
			input:    "SSH\x7f-2.0",
			expected: "SSH -2.0",
		},
		{
			name:     "",
			input:    "\x01\x02SSH\x03\x04-2.0\x05\x06",
			expected: "SSH -2.0",
		},
		{
			name:     "",
			input:    "\x00\x01\x02\x03\x04\x05",
			expected: "",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			result := TrimBanner(tt.input)
			if result != tt.expected {
				t.Errorf("TrimBanner(%q) = %q, want %q",
					tt.input, result, tt.expected)
			}
		})
	}
}

// TestTrimBanner_PreservedCharacters
func TestTrimBanner_PreservedCharacters(t *testing.T) {
	tests := []struct {
		name     string
		input    string
		expected string
	}{
		{
			name:     "",
			input:    "SSH-2.0\nOpenSSH_8.0",
			expected: "SSH-2.0 OpenSSH_8.0", //
		},
		{
			name:     "",
			input:    "SSH-2.0\tOpenSSH_8.0",
			expected: "SSH-2.0 OpenSSH_8.0", //
		},
		{
			name:     "",
			input:    "SSH\n\t2.0\n\tOpenSSH",
			expected: "SSH 2.0 OpenSSH",
		},
		{
			name:     "",
			input:    "SSH\n\n\n2.0",
			expected: "SSH 2.0",
		},
		{
			name:     "WindowsCRLF",
			input:    "SSH-2.0\r\nOpenSSH_8.0",
			expected: "SSH-2.0 OpenSSH_8.0",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			result := TrimBanner(tt.input)
			if result != tt.expected {
				t.Errorf("TrimBanner(%q) = %q, want %q",
					tt.input, result, tt.expected)
			}
		})
	}
}

// TestTrimBanner_SpaceCompression
func TestTrimBanner_SpaceCompression(t *testing.T) {
	tests := []struct {
		name     string
		input    string
		expected string
	}{
		{
			name:     "",
			input:    "SSH  2.0",
			expected: "SSH 2.0",
		},
		{
			name:     "",
			input:    "SSH     2.0     OpenSSH",
			expected: "SSH 2.0 OpenSSH",
		},
		{
			name:     "",
			input:    "SSH \t \n 2.0",
			expected: "SSH 2.0",
		},
		{
			name:     "",
			input:    "     SSH-2.0",
			expected: "SSH-2.0",
		},
		{
			name:     "",
			input:    "SSH-2.0     ",
			expected: "SSH-2.0",
		},
		{
			name:     "",
			input:    "   SSH   2.0   OpenSSH   ",
			expected: "SSH 2.0 OpenSSH",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			result := TrimBanner(tt.input)
			if result != tt.expected {
				t.Errorf("TrimBanner(%q) = %q, want %q",
					tt.input, result, tt.expected)
			}
		})
	}
}

// TestTrimBanner_ProductionScenarios
func TestTrimBanner_ProductionScenarios(t *testing.T) {
	t.Run("SSHBanner", func(t *testing.T) {
		// SSH banner
		input := "\x00\x00SSH-2.0-OpenSSH_8.0 Ubuntu\x00\x00"
		expected := "SSH-2.0-OpenSSH_8.0 Ubuntu"
		result := TrimBanner(input)
		if result != expected {
			t.Errorf("SSH banner: got %q, want %q", result, expected)
		}
	})

	t.Run("HTTPBanner", func(t *testing.T) {
		// HTTP
		input := "  HTTP/1.1 200 OK\r\nServer: nginx/1.18.0  "
		expected := "HTTP/1.1 200 OK Server: nginx/1.18.0"
		result := TrimBanner(input)
		if result != expected {
			t.Errorf("HTTP banner: got %q, want %q", result, expected)
		}
	})

	t.Run("FTPBanner", func(t *testing.T) {
		// FTP
		input := "220\tProFTPD Server\n(Welcome)\n"
		expected := "220 ProFTPD Server (Welcome)"
		result := TrimBanner(input)
		if result != expected {
			t.Errorf("FTP banner: got %q, want %q", result, expected)
		}
	})

	t.Run("MySQLBanner", func(t *testing.T) {
		// MySQL
		input := "\x00\x00\x005.7.30-log\x00"
		expected := "5.7.30-log"
		result := TrimBanner(input)
		if result != expected {
			t.Errorf("MySQL banner: got %q, want %q", result, expected)
		}
	})

	t.Run("TelnetBanner", func(t *testing.T) {
		// TelnetANSI
		// ANSI
		input := "\x1b[2J\x1b[HWelcome to Linux\x1b[0m"
		expected := "[2J [HWelcome to Linux [0m" // ESC
		result := TrimBanner(input)
		if result != expected {
			t.Errorf("Telnet banner: got %q, want %q", result, expected)
		}
	})
}

// TestTrimBanner_EdgeCases
func TestTrimBanner_EdgeCases(t *testing.T) {
	tests := []struct {
		name     string
		input    string
		expected string
	}{
		{
			name:     "",
			input:    "S",
			expected: "S",
		},
		{
			name:     "",
			input:    " ",
			expected: "",
		},
		{
			name:     "",
			input:    "\x00",
			expected: "",
		},
		{
			name:     "ASCII",
			input:    " !\"#$%&'()*+,-./0123456789:;<=>?@ABCDEFGHIJKLMNOPQRSTUVWXYZ[\\]^_`abcdefghijklmnopqrstuvwxyz{|}~",
			expected: "!\"#$%&'()*+,-./0123456789:;<=>?@ABCDEFGHIJKLMNOPQRSTUVWXYZ[\\]^_`abcdefghijklmnopqrstuvwxyz{|}~",
		},
		{
			name:     "",
			input:    "A\x00B\x01C\x1fD E",
			expected: "A B C D E",
		},
		{
			name:     "Banner-1000",
			input:    strings.Repeat("SSH-2.0 ", 125), // 1000
			expected: strings.TrimSpace(strings.Repeat("SSH-2.0 ", 125)),
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			result := TrimBanner(tt.input)
			if result != tt.expected {
				t.Errorf("TrimBanner(%q) = %q, want %q",
					tt.input, result, tt.expected)
			}
		})
	}
}

// TestTrimBanner_ASCIIRanges ASCII
func TestTrimBanner_ASCIIRanges(t *testing.T) {
	t.Run("ASCII-31-", func(t *testing.T) {
		// ASCII 0-31 \n\t
		input := string([]byte{31, 32, 33}) // US, , !
		expected := "!"                     // 3132trim33
		result := TrimBanner(input)
		if result != expected {
			t.Errorf("ASCII 31: got %q, want %q", result, expected)
		}
	})

	t.Run("ASCII-32--", func(t *testing.T) {
		input := string([]byte{32}) //
		expected := ""              // trim
		result := TrimBanner(input)
		if result != expected {
			t.Errorf("ASCII 32: got %q, want %q", result, expected)
		}
	})

	t.Run("ASCII-126--", func(t *testing.T) {
		input := string([]byte{126}) // ~
		expected := "~"
		result := TrimBanner(input)
		if result != expected {
			t.Errorf("ASCII 126: got %q, want %q", result, expected)
		}
	})

	t.Run("ASCII-127-DEL-", func(t *testing.T) {
		input := string([]byte{127}) // DEL
		expected := ""               //
		result := TrimBanner(input)
		if result != expected {
			t.Errorf("ASCII 127: got %q, want %q", result, expected)
		}
	})
}

// TestTrimBanner_SpecialCases
func TestTrimBanner_SpecialCases(t *testing.T) {
	t.Run("-", func(t *testing.T) {
		input := "Line1\nLine2"
		result := TrimBanner(input)
		//
		if !strings.Contains(result, "Line1") || !strings.Contains(result, "Line2") {
			t.Errorf(": got %q", result)
		}
	})

	t.Run("-", func(t *testing.T) {
		input := "Col1\tCol2"
		result := TrimBanner(input)
		//
		if !strings.Contains(result, "Col1") || !strings.Contains(result, "Col2") {
			t.Errorf(": got %q", result)
		}
	})

	t.Run("-", func(t *testing.T) {
		input := "SSH\x00\x01\x02-2.0"
		result := TrimBanner(input)
		//
		expected := "SSH -2.0"
		if result != expected {
			t.Errorf(": got %q, want %q", result, expected)
		}
	})

	t.Run("panic", func(t *testing.T) {
		defer func() {
			if r := recover(); r != nil {
				t.Errorf("panic: %v", r)
			}
		}()
		result := TrimBanner("")
		if result != "" {
			t.Errorf(": got %q", result)
		}
	})
}

// TestTrimBanner_PerformanceBaseline
func TestTrimBanner_PerformanceBaseline(t *testing.T) {
	//
	largeInput := strings.Repeat("SSH-2.0-OpenSSH_8.0 ", 10000) // ~200KB
	result := TrimBanner(largeInput)
	if len(result) == 0 {
		t.Error("")
	}
}

// =============================================================================
// ToMap - Map
// =============================================================================

// TestExtras_ToMap_BasicCases ToMap
func TestExtras_ToMap_BasicCases(t *testing.T) {
	tests := []struct {
		name     string
		extras   Extras
		expected map[string]string
	}{
		{
			name: "",
			extras: Extras{
				VendorProduct:   "Apache httpd",
				Version:         "2.4.41",
				Info:            "Ubuntu",
				Hostname:        "web-server",
				OperatingSystem: "Linux",
				DeviceType:      "general purpose",
				CPE:             "cpe:/a:apache:http_server:2.4.41",
			},
			expected: map[string]string{
				"vendor_product": "Apache httpd",
				"version":        "2.4.41",
				"info":           "Ubuntu",
				"hostname":       "web-server",
				"os":             "Linux",
				"device_type":    "general purpose",
				"cpe":            "cpe:/a:apache:http_server:2.4.41",
			},
		},
		{
			name:     "",
			extras:   Extras{},
			expected: map[string]string{},
		},
		{
			name: "",
			extras: Extras{
				VendorProduct: "OpenSSH",
				Version:       "8.0",
			},
			expected: map[string]string{
				"vendor_product": "OpenSSH",
				"version":        "8.0",
			},
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			result := tt.extras.ToMap()

			//
			if len(result) != len(tt.expected) {
				t.Errorf("ToMap() map = %d, want %d",
					len(result), len(tt.expected))
			}

			//
			for key, expectedValue := range tt.expected {
				if actualValue, ok := result[key]; !ok {
					t.Errorf("ToMap()  %q", key)
				} else if actualValue != expectedValue {
					t.Errorf("ToMap()[%q] = %q, want %q",
						key, actualValue, expectedValue)
				}
			}

			//
			for key := range result {
				if _, ok := tt.expected[key]; !ok {
					t.Errorf("ToMap()  %q = %q",
						key, result[key])
				}
			}
		})
	}
}

// TestExtras_ToMap_EmptyStringFiltering
func TestExtras_ToMap_EmptyStringFiltering(t *testing.T) {
	t.Run("map", func(t *testing.T) {
		extras := Extras{
			VendorProduct:   "Apache",
			Version:         "", //
			Info:            "Ubuntu",
			Hostname:        "", //
			OperatingSystem: "",
			DeviceType:      "",
			CPE:             "",
		}

		result := extras.ToMap()

		//
		if len(result) != 2 {
			t.Errorf("ToMap() , got length %d, want 2", len(result))
		}

		//
		emptyFields := []string{"version", "hostname", "os", "device_type", "cpe"}
		for _, field := range emptyFields {
			if _, exists := result[field]; exists {
				t.Errorf("ToMap()  %q", field)
			}
		}
	})
}
