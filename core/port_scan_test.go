package core

import (
	"fmt"
	"testing"
)

/*
port_scan_test.go - EnhancedPortScan

EnhancedPortScan 228""
- IO (TCP)
-  (errgroup, semaphore)
-  (common.*)
-
-
-


1.
2.
3. IO

"200
"
*/

// =============================================================================
// EnhancedPortScan
// =============================================================================

// calculateTotalTasks EnhancedPortScan:34-42
func calculateTotalTasks(hosts []string, portList []int, exclude map[int]struct{}) int {
	totalTasks := 0
	for range hosts {
		for _, port := range portList {
			if _, excluded := exclude[port]; !excluded {
				totalTasks++
			}
		}
	}
	return totalTasks
}

// TestCalculateTotalTasks
func TestCalculateTotalTasks(t *testing.T) {
	tests := []struct {
		name     string
		hosts    []string
		portList []int
		exclude  map[int]struct{}
		expected int
	}{
		{
			name:     "-",
			hosts:    []string{"192.168.1.1"},
			portList: []int{80},
			exclude:  map[int]struct{}{},
			expected: 1,
		},
		{
			name:     "-",
			hosts:    []string{"192.168.1.1"},
			portList: []int{80, 443, 8080},
			exclude:  map[int]struct{}{},
			expected: 3,
		},
		{
			name:     "-",
			hosts:    []string{"192.168.1.1", "192.168.1.2", "192.168.1.3"},
			portList: []int{80},
			exclude:  map[int]struct{}{},
			expected: 3,
		},
		{
			name:     "-",
			hosts:    []string{"192.168.1.1", "192.168.1.2"},
			portList: []int{80, 443, 8080},
			exclude:  map[int]struct{}{},
			expected: 6, // 2 hosts * 3 ports
		},
		{
			name:     "-",
			hosts:    []string{"192.168.1.1"},
			portList: []int{80, 443, 8080},
			exclude:  map[int]struct{}{443: {}},
			expected: 2, // 80, 8080
		},
		{
			name:     "-",
			hosts:    []string{"192.168.1.1", "192.168.1.2"},
			portList: []int{80, 443, 8080, 3306},
			exclude:  map[int]struct{}{443: {}, 3306: {}},
			expected: 4, // 2 hosts * 2 ports (80, 8080)
		},
		{
			name:     "",
			hosts:    []string{},
			portList: []int{80, 443},
			exclude:  map[int]struct{}{},
			expected: 0,
		},
		{
			name:     "",
			hosts:    []string{"192.168.1.1"},
			portList: []int{},
			exclude:  map[int]struct{}{},
			expected: 0,
		},
		{
			name:     "",
			hosts:    []string{"192.168.1.1"},
			portList: []int{80, 443},
			exclude:  map[int]struct{}{80: {}, 443: {}},
			expected: 0,
		},
		{
			name:     "",
			hosts:    []string{"192.168.1.1", "192.168.1.2", "192.168.1.3", "192.168.1.4", "192.168.1.5"},
			portList: []int{21, 22, 23, 80, 443, 3306, 3389, 8080, 8443, 9090},
			exclude:  map[int]struct{}{},
			expected: 50, // 5 hosts * 10 ports
		},
		{
			name:     "-",
			hosts:    []string{"10.0.0.1", "10.0.0.2", "10.0.0.3"},
			portList: []int{80, 443, 8080, 8443, 3000, 3001, 3002, 3003, 3004, 3005},
			exclude:  map[int]struct{}{8080: {}, 8443: {}},
			expected: 24, // 3 hosts * 8 ports
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			result := calculateTotalTasks(tt.hosts, tt.portList, tt.exclude)
			if result != tt.expected {
				t.Errorf("calculateTotalTasks() = %d,  %d", result, tt.expected)
			}
		})
	}
}

// =============================================================================
// EnhancedPortScan:67
// =============================================================================

// formatAddress :EnhancedPortScan
func formatAddress(host string, port int) string {
	return fmt.Sprintf("%s:%d", host, port)
}

// TestFormatAddress
func TestFormatAddress(t *testing.T) {
	tests := []struct {
		name     string
		host     string
		port     int
		expected string
	}{
		{
			name:     "IPv4",
			host:     "192.168.1.1",
			port:     80,
			expected: "192.168.1.1:80",
		},
		{
			name:     "",
			host:     "example.com",
			port:     443,
			expected: "example.com:443",
		},
		{
			name:     "localhost",
			host:     "localhost",
			port:     8080,
			expected: "localhost:8080",
		},
		{
			name:     "",
			host:     "10.0.0.1",
			port:     65535,
			expected: "10.0.0.1:65535",
		},
		{
			name:     "",
			host:     "10.0.0.1",
			port:     1,
			expected: "10.0.0.1:1",
		},
		{
			name:     "HTTP",
			host:     "192.168.1.100",
			port:     80,
			expected: "192.168.1.100:80",
		},
		{
			name:     "HTTPS",
			host:     "192.168.1.100",
			port:     443,
			expected: "192.168.1.100:443",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			result := formatAddress(tt.host, tt.port)
			if result != tt.expected {
				t.Errorf("formatAddress() = %q,  %q", result, tt.expected)
			}
		})
	}
}

// =============================================================================
// EnhancedPortScan:28-32
// =============================================================================

// buildExcludeMap EnhancedPortScan
func buildExcludeMap(excludePorts []int) map[int]struct{} {
	exclude := make(map[int]struct{}, len(excludePorts))
	for _, p := range excludePorts {
		exclude[p] = struct{}{}
	}
	return exclude
}

// TestBuildExcludeMap
func TestBuildExcludeMap(t *testing.T) {
	tests := []struct {
		name          string
		excludePorts  []int
		testPort      int
		shouldExclude bool
	}{
		{
			name:          "",
			excludePorts:  []int{},
			testPort:      80,
			shouldExclude: false,
		},
		{
			name:          "-",
			excludePorts:  []int{443},
			testPort:      443,
			shouldExclude: true,
		},
		{
			name:          "-",
			excludePorts:  []int{443},
			testPort:      80,
			shouldExclude: false,
		},
		{
			name:          "-",
			excludePorts:  []int{80, 443, 8080},
			testPort:      80,
			shouldExclude: true,
		},
		{
			name:          "-",
			excludePorts:  []int{80, 443, 8080},
			testPort:      443,
			shouldExclude: true,
		},
		{
			name:          "-",
			excludePorts:  []int{80, 443, 8080},
			testPort:      8080,
			shouldExclude: true,
		},
		{
			name:          "-",
			excludePorts:  []int{80, 443, 8080},
			testPort:      3306,
			shouldExclude: false,
		},
		{
			name:          "",
			excludePorts:  []int{21, 22, 23, 25, 53, 110, 143, 445, 3389},
			testPort:      3389,
			shouldExclude: true,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			excludeMap := buildExcludeMap(tt.excludePorts)

			//
			if len(excludeMap) != len(tt.excludePorts) {
				t.Errorf("excludeMap = %d,  %d", len(excludeMap), len(tt.excludePorts))
			}

			//
			_, excluded := excludeMap[tt.testPort]
			if excluded != tt.shouldExclude {
				t.Errorf(" %d  = %v,  %v", tt.testPort, excluded, tt.shouldExclude)
			}
		})
	}
}

// TestBuildExcludeMap_DuplicatePorts
func TestBuildExcludeMap_DuplicatePorts(t *testing.T) {
	excludePorts := []int{80, 443, 80, 443, 80}
	excludeMap := buildExcludeMap(excludePorts)

	// map
	if len(excludeMap) != 2 {
		t.Errorf("excludeMap, 2,  %d", len(excludeMap))
	}

	//
	if _, ok := excludeMap[80]; !ok {
		t.Error("80")
	}
	if _, ok := excludeMap[443]; !ok {
		t.Error("443")
	}
}

// =============================================================================
//  +
// =============================================================================

// TestIntegratedTaskCalculation
func TestIntegratedTaskCalculation(t *testing.T) {
	tests := []struct {
		name         string
		hosts        []string
		portList     []int
		excludePorts []int
		expected     int
	}{
		{
			name:         "-",
			hosts:        []string{"192.168.1.1", "192.168.1.2"},
			portList:     []int{80, 443, 8080},
			excludePorts: []int{},
			expected:     6, // 2*3
		},
		{
			name:         "-",
			hosts:        []string{"192.168.1.1", "192.168.1.2"},
			portList:     []int{80, 443, 8080},
			excludePorts: []int{443},
			expected:     4, // 2*2
		},
		{
			name:         "C",
			hosts:        make([]string, 254), // 254
			portList:     []int{80, 443, 22, 3389, 3306},
			excludePorts: []int{22}, // SSH
			expected:     1016,      // 254 * 4
		},
		{
			name:         "",
			hosts:        []string{"192.168.1.1"},
			portList:     []int{80, 443},
			excludePorts: []int{80, 443},
			expected:     0,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			// hosts
			if len(tt.hosts) == 254 && tt.hosts[0] == "" {
				for i := range tt.hosts {
					tt.hosts[i] = fmt.Sprintf("192.168.1.%d", i+1)
				}
			}

			excludeMap := buildExcludeMap(tt.excludePorts)
			result := calculateTotalTasks(tt.hosts, tt.portList, excludeMap)

			if result != tt.expected {
				t.Errorf(": calculateTotalTasks() = %d,  %d", result, tt.expected)
			}
		})
	}
}

// =============================================================================
//
// =============================================================================

// TestCalculateTotalTasks_EdgeCases
func TestCalculateTotalTasks_EdgeCases(t *testing.T) {
	t.Run("nil", func(t *testing.T) {
		result := calculateTotalTasks(nil, []int{80}, map[int]struct{}{})
		if result != 0 {
			t.Errorf("nil0,  %d", result)
		}
	})

	t.Run("nil", func(t *testing.T) {
		result := calculateTotalTasks([]string{"192.168.1.1"}, nil, map[int]struct{}{})
		if result != 0 {
			t.Errorf("nil0,  %d", result)
		}
	})

	t.Run("nil", func(t *testing.T) {
		result := calculateTotalTasks([]string{"192.168.1.1"}, []int{80}, nil)
		if result != 1 {
			t.Errorf("nil, 1,  %d", result)
		}
	})

	t.Run("", func(t *testing.T) {
		excludeMap := buildExcludeMap([]int{65535})
		if _, ok := excludeMap[65535]; !ok {
			t.Error("65535")
		}
	})

	t.Run("0", func(t *testing.T) {
		excludeMap := buildExcludeMap([]int{0})
		if _, ok := excludeMap[0]; !ok {
			t.Error("0")
		}
	})
}

// =============================================================================
//
// =============================================================================

// BenchmarkCalculateTotalTasks
func BenchmarkCalculateTotalTasks(b *testing.B) {
	// C: 254 * 10
	hosts := make([]string, 254)
	for i := range hosts {
		hosts[i] = fmt.Sprintf("192.168.1.%d", i+1)
	}
	portList := []int{21, 22, 80, 443, 3306, 3389, 8080, 8443, 9090, 9200}
	exclude := map[int]struct{}{}

	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		calculateTotalTasks(hosts, portList, exclude)
	}
}

// BenchmarkBuildExcludeMap
func BenchmarkBuildExcludeMap(b *testing.B) {
	excludePorts := []int{21, 22, 23, 25, 53, 110, 143, 445, 3389, 1433}

	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		buildExcludeMap(excludePorts)
	}
}

// =============================================================================
//
// =============================================================================

// TestBuildServiceLogMessage
// : "addr service version/banner"
func TestBuildServiceLogMessage(t *testing.T) {
	tests := []struct {
		name        string
		addr        string
		serviceInfo *ServiceInfo
		isWeb       bool
		wantContain []string //
	}{
		{
			name: "HTTP",
			addr: "192.168.1.1:80",
			serviceInfo: &ServiceInfo{
				Name:    "http",
				Version: "1.1",
				Banner:  "",
				Extras:  map[string]string{},
			},
			isWeb:       true,
			wantContain: []string{"192.168.1.1:80", "http", "1.1"},
		},
		{
			name: "BannerSSH",
			addr: "10.0.0.1:22",
			serviceInfo: &ServiceInfo{
				Name:    "ssh",
				Version: "OpenSSH_8.0",
				Banner:  "SSH-2.0-OpenSSH_8.0",
				Extras:  map[string]string{},
			},
			isWeb:       false,
			wantContain: []string{"10.0.0.1:22", "ssh", "SSH-2.0-OpenSSH_8.0"}, // BannerVersion
		},
		{
			name: "",
			addr: "172.16.0.1:3306",
			serviceInfo: &ServiceInfo{
				Name:    "mysql",
				Version: "5.7.30",
				Banner:  "",
				Extras: map[string]string{
					"vendor_product": "MySQL Community Server",
					"os":             "Linux",
					"info":           "utf8_general_ci",
				},
			},
			isWeb:       false,
			wantContain: []string{"172.16.0.1:3306", "mysql", "5.7.30"}, // Extras
		},
		{
			name: "",
			addr: "192.168.1.1:8888",
			serviceInfo: &ServiceInfo{
				Name:    "unknown",
				Version: "",
				Banner:  "",
				Extras:  map[string]string{},
			},
			isWeb:       false,
			wantContain: []string{"192.168.1.1:8888"}, // unknown
		},
		{
			name: "BannerVersion",
			addr: "10.0.0.1:21",
			serviceInfo: &ServiceInfo{
				Name:    "ftp",
				Version: "2.0",
				Banner:  string(make([]byte, 200)), // 100banner
				Extras:  map[string]string{},
			},
			isWeb:       false,
			wantContain: []string{"10.0.0.1:21", "ftp", "2.0"}, // BannerVersion
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			result := buildServiceLogMessage(tt.addr, tt.serviceInfo, tt.isWeb)

			//
			for _, want := range tt.wantContain {
				if !contains(result, want) {
					t.Errorf("buildServiceLogMessage() \n: %q\n: %q", want, result)
				}
			}
		})
	}
}

// contains
func contains(s, substr string) bool {
	return len(s) >= len(substr) && (s == substr || len(substr) == 0 ||
		(len(s) > 0 && len(substr) > 0 && indexOf(s, substr) >= 0))
}

// indexOf
func indexOf(s, substr string) int {
	for i := 0; i <= len(s)-len(substr); i++ {
		if s[i:i+len(substr)] == substr {
			return i
		}
	}
	return -1
}

// =============================================================================
//
// =============================================================================

/*
 - isResourceExhaustedError



"
"
*/

// TestIsResourceExhaustedError_ActualErrors
func TestIsResourceExhaustedError_ActualErrors(t *testing.T) {
	tests := []struct {
		name     string
		err      error
		expected bool
	}{
		{
			name:     "-Linux",
			err:      fmt.Errorf("socket: too many open files"),
			expected: true,
		},
		{
			name:     "-",
			err:      fmt.Errorf("too many open files"),
			expected: true,
		},
		{
			name:     "",
			err:      fmt.Errorf("write: no buffer space available"),
			expected: true,
		},
		{
			name:     "",
			err:      fmt.Errorf("dial tcp: cannot assign requested address"),
			expected: true,
		},
		{
			name:     "-",
			err:      fmt.Errorf("read tcp 192.168.1.1:1234->10.0.0.1:80: connection reset by peer"),
			expected: true,
		},
		{
			name:     "address exhaustion",
			err:      fmt.Errorf("bind: cannot assign requested address"),
			expected: true,
		},
		{
			name:     "nil",
			err:      nil,
			expected: false,
		},
		{
			name:     "-",
			err:      fmt.Errorf("dial tcp: i/o timeout"),
			expected: false,
		},
		{
			name:     "-",
			err:      fmt.Errorf("connection refused"),
			expected: false,
		},
		{
			name:     "",
			err:      fmt.Errorf("authentication failed"),
			expected: false,
		},
		{
			name:     "",
			err:      fmt.Errorf(""),
			expected: false,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			result := isResourceExhaustedError(tt.err)
			if result != tt.expected {
				t.Errorf("isResourceExhaustedError() = %v, want %v (error: %v)",
					result, tt.expected, tt.err)
			}
		})
	}
}

// TestIsResourceExhaustedError_EdgeCases
func TestIsResourceExhaustedError_EdgeCases(t *testing.T) {
	tests := []struct {
		name     string
		err      error
		expected bool
	}{
		{
			name:     "",
			err:      fmt.Errorf("Too Many Open Files"),
			expected: false, //
		},
		{
			name:     "",
			err:      fmt.Errorf("some error with no buffer space available suffix"),
			expected: true, // strings.Contains
		},
		{
			name:     "-",
			err:      fmt.Errorf("too many open files and no buffer space available"),
			expected: true,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			result := isResourceExhaustedError(tt.err)
			if result != tt.expected {
				t.Errorf("isResourceExhaustedError() = %v, want %v (error: %v)",
					result, tt.expected, tt.err)
			}
		})
	}
}

// TestIsResourceExhaustedError_ProductionScenarios
func TestIsResourceExhaustedError_ProductionScenarios(t *testing.T) {
	// 1ulimit
	t.Run("ulimit", func(t *testing.T) {
		err := fmt.Errorf("dial tcp 10.0.0.1:22: socket: too many open files")
		if !isResourceExhaustedError(err) {
			t.Error("ulimit")
		}
	})

	// 2Windows
	t.Run("Windows", func(t *testing.T) {
		err := fmt.Errorf("dial tcp :0: bind: cannot assign requested address")
		if !isResourceExhaustedError(err) {
			t.Error("")
		}
	})

	// 3
	t.Run("", func(t *testing.T) {
		err := fmt.Errorf("read tcp: connection reset by peer")
		if !isResourceExhaustedError(err) {
			t.Error("")
		}
	})

	// 4
	t.Run("-", func(t *testing.T) {
		err := fmt.Errorf("ssh: handshake failed: ssh: unable to authenticate")
		if isResourceExhaustedError(err) {
			t.Error("")
		}
	})
}
