package core

import (
	"testing"

	"github.com/shadow1ng/fscan/common"
)

/*
service_scanner_test.go - ServiceScanStrategy

service_scanner.go IO

1. parsePortList -
2. shouldPerformLivenessCheck -
3. convertToTargetInfos - host:port


- Execute, performHostScan - IO +
- discoverTargets - CheckLive, EnhancedPortScan
- handleUDPPorts - common.Port
- LogPluginInfo -

"
"
*/

// =============================================================================
//
// =============================================================================

/*
 - parsePortList


  -
  -
  -

"
bug"
*/

// TestParsePortList_BasicParsing
func TestParsePortList_BasicParsing(t *testing.T) {
	s := NewServiceScanStrategy()

	tests := []struct {
		name     string
		input    string
		expected []int
	}{
		{
			name:     "",
			input:    "22",
			expected: []int{22},
		},
		{
			name:     "-",
			input:    "22,80",
			expected: []int{22, 80},
		},
		{
			name:     "",
			input:    "22,80,443,3306",
			expected: []int{22, 80, 443, 3306},
		},
		{
			name:     "",
			input:    "",
			expected: []int{},
		},
		{
			name:     "all",
			input:    "all",
			expected: []int{},
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			result := s.parsePortList(tt.input)
			if !intSlicesEqual(result, tt.expected) {
				t.Errorf("parsePortList(%q) = %v, want %v",
					tt.input, result, tt.expected)
			}
		})
	}
}

// TestParsePortList_Whitespace
func TestParsePortList_Whitespace(t *testing.T) {
	s := NewServiceScanStrategy()

	tests := []struct {
		name     string
		input    string
		expected []int
	}{
		{
			name:     "",
			input:    " 22 ",
			expected: []int{22},
		},
		{
			name:     "",
			input:    "22 , 80",
			expected: []int{22, 80},
		},
		{
			name:     "",
			input:    "  22  ,  80  ,  443  ",
			expected: []int{22, 80, 443},
		},
		{
			name:     "Tab",
			input:    "22\t,\t80",
			expected: []int{22, 80},
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			result := s.parsePortList(tt.input)
			if !intSlicesEqual(result, tt.expected) {
				t.Errorf("parsePortList(%q) = %v, want %v",
					tt.input, result, tt.expected)
			}
		})
	}
}

// TestParsePortList_RangeValidation
func TestParsePortList_RangeValidation(t *testing.T) {
	s := NewServiceScanStrategy()

	tests := []struct {
		name     string
		input    string
		expected []int
		note     string
	}{
		{
			name:     "-1",
			input:    "1",
			expected: []int{1},
			note:     "1",
		},
		{
			name:     "-65535",
			input:    "65535",
			expected: []int{65535},
			note:     "65535",
		},
		{
			name:     "-165535",
			input:    "1,65535",
			expected: []int{1, 65535},
			note:     "",
		},
		{
			name:     "0-",
			input:    "0",
			expected: []int{},
			note:     "0",
		},
		{
			name:     "65536-",
			input:    "65536",
			expected: []int{},
			note:     "",
		},
		{
			name:     "",
			input:    "-1",
			expected: []int{},
			note:     "",
		},
		{
			name:     "",
			input:    "0,22,80,65536,443",
			expected: []int{22, 80, 443},
			note:     "",
		},
		{
			name:     "",
			input:    "1,1023,1024,49151,49152,65535",
			expected: []int{1, 1023, 1024, 49151, 49152, 65535},
			note:     "",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			result := s.parsePortList(tt.input)
			if !intSlicesEqual(result, tt.expected) {
				t.Errorf("parsePortList(%q) = %v, want %v\nNote: %s",
					tt.input, result, tt.expected, tt.note)
			}
		})
	}
}

// TestParsePortList_InvalidInput
func TestParsePortList_InvalidInput(t *testing.T) {
	s := NewServiceScanStrategy()

	tests := []struct {
		name     string
		input    string
		expected []int
		note     string
	}{
		{
			name:     "",
			input:    "abc",
			expected: []int{},
			note:     "",
		},
		{
			name:     "",
			input:    "22,abc,80",
			expected: []int{22, 80},
			note:     "",
		},
		{
			name:     "",
			input:    "22.5",
			expected: []int{},
			note:     "",
		},
		{
			name:     "",
			input:    "1e3",
			expected: []int{},
			note:     "",
		},
		{
			name:     "",
			input:    "22,,80",
			expected: []int{22, 80},
			note:     "",
		},
		{
			name:     "",
			input:    ",,,",
			expected: []int{},
			note:     "",
		},
		{
			name:     "",
			input:    "999999",
			expected: []int{},
			note:     "",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			result := s.parsePortList(tt.input)
			if !intSlicesEqual(result, tt.expected) {
				t.Errorf("parsePortList(%q) = %v, want %v\nNote: %s",
					tt.input, result, tt.expected, tt.note)
			}
		})
	}
}

// TestParsePortList_ProductionScenarios
func TestParsePortList_ProductionScenarios(t *testing.T) {
	s := NewServiceScanStrategy()

	t.Run("Web", func(t *testing.T) {
		input := "80,443,8080,8443"
		expected := []int{80, 443, 8080, 8443}
		result := s.parsePortList(input)
		if !intSlicesEqual(result, expected) {
			t.Errorf("Web")
		}
	})

	t.Run("", func(t *testing.T) {
		input := "3306,5432,1433,27017"
		expected := []int{3306, 5432, 1433, 27017}
		result := s.parsePortList(input)
		if !intSlicesEqual(result, expected) {
			t.Errorf("")
		}
	})

	t.Run("", func(t *testing.T) {
		//  "22, 80, 443"
		input := "22, 80, 443"
		expected := []int{22, 80, 443}
		result := s.parsePortList(input)
		if !intSlicesEqual(result, expected) {
			t.Errorf("")
		}
	})

	t.Run("", func(t *testing.T) {
		// 0
		input := "0,22,80"
		expected := []int{22, 80}
		result := s.parsePortList(input)
		if !intSlicesEqual(result, expected) {
			t.Errorf("0")
		}
	})

	t.Run("-", func(t *testing.T) {
		//  49152-65535
		input := "49152,50000,60000,65535"
		expected := []int{49152, 50000, 60000, 65535}
		result := s.parsePortList(input)
		if !intSlicesEqual(result, expected) {
			t.Errorf("")
		}
	})
}

// TestParsePortList_ReturnValue
func TestParsePortList_ReturnValue(t *testing.T) {
	s := NewServiceScanStrategy()

	t.Run("nil", func(t *testing.T) {
		result := s.parsePortList("")
		if result == nil {
			t.Error("nil")
		}
	})

	t.Run("-", func(t *testing.T) {
		//  "22,22" [22, 22]
		//
		input := "22,22"
		result := s.parsePortList(input)
		//
		if len(result) != 2 || result[0] != 22 || result[1] != 22 {
			t.Errorf("22")
		}
	})
}

// intSlicesEqual int
func intSlicesEqual(a, b []int) bool {
	if len(a) != len(b) {
		return false
	}
	for i := range a {
		if a[i] != b[i] {
			return false
		}
	}
	return true
}

// =============================================================================
//
// =============================================================================

// TestShouldPerformLivenessCheck
func TestShouldPerformLivenessCheck(t *testing.T) {
	strategy := NewServiceScanStrategy()

	tests := []struct {
		name        string
		hosts       []string
		disablePing bool
		expected    bool
	}{
		{
			name:        "+Ping",
			hosts:       []string{"192.168.1.1", "192.168.1.2", "192.168.1.3"},
			disablePing: false,
			expected:    true,
		},
		{
			name:        "+Ping",
			hosts:       []string{"192.168.1.1", "192.168.1.2"},
			disablePing: true,
			expected:    false,
		},
		{
			name:        "+Ping",
			hosts:       []string{"192.168.1.1"},
			disablePing: false,
			expected:    false, //
		},
		{
			name:        "+Ping",
			hosts:       []string{"192.168.1.1"},
			disablePing: true,
			expected:    false,
		},
		{
			name:        "+Ping",
			hosts:       []string{},
			disablePing: false,
			expected:    false,
		},
		{
			name:        "+Ping",
			hosts:       []string{},
			disablePing: true,
			expected:    false,
		},
		{
			name:        "-",
			hosts:       []string{"192.168.1.1", "192.168.1.2"},
			disablePing: false,
			expected:    true, // >1
		},
		{
			name:        "",
			hosts:       make([]string, 100),
			disablePing: false,
			expected:    true,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			//  Config
			cfg := common.GetGlobalConfig()
			oldDisablePing := cfg.DisablePing
			cfg.DisablePing = tt.disablePing
			defer func() {
				cfg.DisablePing = oldDisablePing
			}()

			result := strategy.shouldPerformLivenessCheck(tt.hosts, cfg)

			if result != tt.expected {
				t.Errorf("shouldPerformLivenessCheck() = %v,  %v (hosts=%d, disablePing=%v)",
					result, tt.expected, len(tt.hosts), tt.disablePing)
			}
		})
	}
}

// =============================================================================
//
// =============================================================================

// TestConvertToTargetInfos
func TestConvertToTargetInfos(t *testing.T) {
	strategy := NewServiceScanStrategy()

	tests := []struct {
		name         string
		ports        []string
		baseInfo     common.HostInfo
		expectedLen  int
		validateFunc func(*testing.T, []common.HostInfo)
	}{
		{
			name:        "",
			ports:       []string{"192.168.1.1:80"},
			baseInfo:    common.HostInfo{},
			expectedLen: 1,
			validateFunc: func(t *testing.T, infos []common.HostInfo) {
				if infos[0].Host != "192.168.1.1" {
					t.Errorf("Host = %q,  '192.168.1.1'", infos[0].Host)
				}
				if infos[0].Port != 80 {
					t.Errorf("Ports = %q,  '80'", infos[0].Port)
				}
			},
		},
		{
			name:        "",
			ports:       []string{"192.168.1.1:80", "192.168.1.2:443", "192.168.1.3:8080"},
			baseInfo:    common.HostInfo{},
			expectedLen: 3,
			validateFunc: func(t *testing.T, infos []common.HostInfo) {
				expected := []struct {
					host string
					port int
				}{
					{"192.168.1.1", 80},
					{"192.168.1.2", 443},
					{"192.168.1.3", 8080},
				}
				for i, exp := range expected {
					if infos[i].Host != exp.host {
						t.Errorf("infos[%d].Host = %q,  %q", i, infos[i].Host, exp.host)
					}
					if infos[i].Port != exp.port {
						t.Errorf("infos[%d].Port = %d,  %d", i, infos[i].Port, exp.port)
					}
				}
			},
		},
		{
			name:  "baseInfo",
			ports: []string{"192.168.1.1:80"},
			baseInfo: common.HostInfo{
				URL:  "http://example.com",
				Info: []string{"info1", "info2"},
			},
			expectedLen: 1,
			validateFunc: func(t *testing.T, infos []common.HostInfo) {
				if infos[0].URL != "http://example.com" {
					t.Errorf("URL = %q,  'http://example.com'", infos[0].URL)
				}
				if len(infos[0].Info) != 2 {
					t.Errorf("Infostr = %d,  2", len(infos[0].Info))
				}
			},
		},
		{
			name:         "",
			ports:        []string{},
			baseInfo:     common.HostInfo{},
			expectedLen:  0,
			validateFunc: nil,
		},
		{
			name:         "-",
			ports:        []string{"192.168.1.1"},
			baseInfo:     common.HostInfo{},
			expectedLen:  0, //
			validateFunc: nil,
		},
		{
			name:         "-",
			ports:        []string{"192.168.1.1:80:443"},
			baseInfo:     common.HostInfo{},
			expectedLen:  0, //
			validateFunc: nil,
		},
		{
			name:        "-",
			ports:       []string{"192.168.1.1:80", "invalid", "192.168.1.2:443"},
			baseInfo:    common.HostInfo{},
			expectedLen: 2,
			validateFunc: func(t *testing.T, infos []common.HostInfo) {
				if infos[0].Host != "192.168.1.1" || infos[0].Port != 80 {
					t.Errorf(": %s:%d", infos[0].Host, infos[0].Port)
				}
				if infos[1].Host != "192.168.1.2" || infos[1].Port != 443 {
					t.Errorf(": %s:%d", infos[1].Host, infos[1].Port)
				}
			},
		},
		{
			name:         "IPv6",
			ports:        []string{"::1:8080"},
			baseInfo:     common.HostInfo{},
			expectedLen:  0, // Split
			validateFunc: nil,
		},
		{
			name:        "+",
			ports:       []string{"example.com:80", "test.local:443"},
			baseInfo:    common.HostInfo{},
			expectedLen: 2,
			validateFunc: func(t *testing.T, infos []common.HostInfo) {
				if infos[0].Host != "example.com" {
					t.Errorf("Host = %q,  'example.com'", infos[0].Host)
				}
				if infos[1].Host != "test.local" {
					t.Errorf("Host = %q,  'test.local'", infos[1].Host)
				}
			},
		},
		{
			name:         "0-",
			ports:        []string{"192.168.1.1:0"},
			baseInfo:     common.HostInfo{},
			expectedLen:  0, // 0
			validateFunc: nil,
		},
		{
			name:        "-65535",
			ports:       []string{"192.168.1.1:65535"},
			baseInfo:    common.HostInfo{},
			expectedLen: 1,
			validateFunc: func(t *testing.T, infos []common.HostInfo) {
				if infos[0].Port != 65535 {
					t.Errorf("Ports = %q,  '65535'", infos[0].Port)
				}
			},
		},
		{
			name:         "-",
			ports:        []string{"192.168.1.1:65536"},
			baseInfo:     common.HostInfo{},
			expectedLen:  0, // 65536
			validateFunc: nil,
		},
		{
			name:         "-",
			ports:        []string{"192.168.1.1:-80"},
			baseInfo:     common.HostInfo{},
			expectedLen:  0, //
			validateFunc: nil,
		},
		{
			name:        "-",
			ports:       []string{"192.168.1.1:80", "192.168.1.2:0", "192.168.1.3:65536", "192.168.1.4:443"},
			baseInfo:    common.HostInfo{},
			expectedLen: 2, // 80443
			validateFunc: func(t *testing.T, infos []common.HostInfo) {
				if infos[0].Port != 80 {
					t.Errorf(" = %q,  '80'", infos[0].Port)
				}
				if infos[1].Port != 443 {
					t.Errorf(" = %q,  '443'", infos[1].Port)
				}
			},
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			result := strategy.convertToTargetInfos(tt.ports, tt.baseInfo)

			//
			if len(result) != tt.expectedLen {
				t.Errorf("convertToTargetInfos()  = %d,  %d", len(result), tt.expectedLen)
			}

			//
			if tt.validateFunc != nil && len(result) > 0 {
				tt.validateFunc(t, result)
			}
		})
	}
}

// =============================================================================
//
// =============================================================================

// TestConvertToTargetInfos_EdgeCases
func TestConvertToTargetInfos_EdgeCases(t *testing.T) {
	strategy := NewServiceScanStrategy()

	t.Run("", func(t *testing.T) {
		ports := []string{""}
		result := strategy.convertToTargetInfos(ports, common.HostInfo{})
		if len(result) != 0 {
			t.Errorf(",  %d", len(result))
		}
	})

	t.Run("", func(t *testing.T) {
		ports := []string{":"}
		result := strategy.convertToTargetInfos(ports, common.HostInfo{})
		// Split["", ""]TrimSpace
		if len(result) != 0 {
			t.Errorf(",  %d", len(result))
		}
	})

	t.Run("", func(t *testing.T) {
		ports := []string{"192.168.1.1 : 80"}
		result := strategy.convertToTargetInfos(ports, common.HostInfo{})
		// Split["192.168.1.1 ", " 80"]TrimSpace
		if len(result) != 1 {
			t.Errorf("1,  %d", len(result))
		}
		if len(result) > 0 {
			//
			if result[0].Host != "192.168.1.1" {
				t.Errorf("Host = %q,  '192.168.1.1'", result[0].Host)
			}
			if result[0].Port != 80 {
				t.Errorf("Ports = %q,  '80'", result[0].Port)
			}
		}
	})

	t.Run("", func(t *testing.T) {
		var ports []string
		for i := 1; i <= 1000; i++ {
			ports = append(ports, "192.168.1.1:"+string(rune(i)))
		}
		result := strategy.convertToTargetInfos(ports, common.HostInfo{})
		// runepanic
		if result == nil {
			t.Error("nil")
		}
	})
}

// TestParsePortList_SpecialCases
func TestParsePortList_SpecialCases(t *testing.T) {
	strategy := NewServiceScanStrategy()

	t.Run("Unicode", func(t *testing.T) {
		//
		result := strategy.parsePortList("80443")
		//
		if len(result) != 0 {
			t.Errorf(",  %d", len(result))
		}
	})

	t.Run("", func(t *testing.T) {
		result := strategy.parsePortList("80\t443")
		//
		if len(result) != 0 {
			t.Errorf(",  %d", len(result))
		}
	})

	t.Run("", func(t *testing.T) {
		result := strategy.parsePortList("80\n443")
		//
		if len(result) != 0 {
			t.Errorf(",  %d", len(result))
		}
	})
}

// TestShouldPerformLivenessCheck_ConcurrentSafety
func TestShouldPerformLivenessCheck_ConcurrentSafety(t *testing.T) {
	strategy := NewServiceScanStrategy()
	hosts := []string{"192.168.1.1", "192.168.1.2"}

	//
	cfg := common.GetGlobalConfig()
	oldDisablePing := cfg.DisablePing
	defer func() {
		cfg.DisablePing = oldDisablePing
	}()

	cfg.DisablePing = false

	//
	done := make(chan bool)
	for i := 0; i < 100; i++ {
		go func() {
			_ = strategy.shouldPerformLivenessCheck(hosts, cfg)
			done <- true
		}()
	}

	// goroutine
	for i := 0; i < 100; i++ {
		<-done
	}
}

// =============================================================================
//
// =============================================================================

// TestConvertToTargetInfos_DeepCopy Infostr
func TestConvertToTargetInfos_DeepCopy(t *testing.T) {
	strategy := NewServiceScanStrategy()

	t.Run("Infostr", func(t *testing.T) {
		baseInfo := common.HostInfo{
			Info: []string{"info1", "info2"},
		}

		//
		result := strategy.convertToTargetInfos(
			[]string{"192.168.1.1:80", "192.168.1.2:80"},
			baseInfo,
		)

		if len(result) != 2 {
			t.Fatalf("2,  %d", len(result))
		}

		// targetInfostr
		if len(result[0].Info) != 2 || len(result[1].Info) != 2 {
			t.Error("Infostr")
		}

		// targetInfostr
		result[0].Info = append(result[0].Info, "modified")

		// targetInfostr
		if len(result[1].Info) != 2 {
			t.Errorf(": result[1].Info = %d,  2 (result[0])",
				len(result[1].Info))
		}

		// baseInfoInfostr
		if len(baseInfo.Info) != 2 {
			t.Errorf(": baseInfo.Info = %d,  2 ()",
				len(baseInfo.Info))
		}
	})

	t.Run("Infostrpanic", func(t *testing.T) {
		baseInfo := common.HostInfo{
			Info: nil,
		}

		result := strategy.convertToTargetInfos(
			[]string{"192.168.1.1:80"},
			baseInfo,
		)

		if len(result) != 1 {
			t.Fatalf("1,  %d", len(result))
		}

		// panic
		if result[0].Info != nil {
			t.Error("nil Infostrnil")
		}
	})

	t.Run("slice", func(t *testing.T) {
		baseInfo := common.HostInfo{
			Info: []string{},
		}

		result := strategy.convertToTargetInfos(
			[]string{"192.168.1.1:80"},
			baseInfo,
		)

		// slice
		if len(result) != 1 {
			t.Fatalf("1,  %d", len(result))
		}
	})
}
