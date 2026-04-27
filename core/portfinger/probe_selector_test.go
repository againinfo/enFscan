package portfinger

import (
	"testing"
)

func TestPortInRange(t *testing.T) {
	tests := []struct {
		name     string
		port     int
		portsStr string
		expected bool
	}{
		{
			name:     "",
			port:     80,
			portsStr: "80",
			expected: true,
		},
		{
			name:     "",
			port:     81,
			portsStr: "80",
			expected: false,
		},
		{
			name:     "",
			port:     443,
			portsStr: "80,443,8080",
			expected: true,
		},
		{
			name:     "",
			port:     8443,
			portsStr: "80,443,8080",
			expected: false,
		},
		{
			name:     "-",
			port:     1000,
			portsStr: "1000-2000",
			expected: true,
		},
		{
			name:     "-",
			port:     2000,
			portsStr: "1000-2000",
			expected: true,
		},
		{
			name:     "-",
			port:     1500,
			portsStr: "1000-2000",
			expected: true,
		},
		{
			name:     "-",
			port:     999,
			portsStr: "1000-2000",
			expected: false,
		},
		{
			name:     "-",
			port:     2001,
			portsStr: "1000-2000",
			expected: false,
		},
		{
			name:     "-",
			port:     22,
			portsStr: "22,80,443,1000-2000,8080",
			expected: true,
		},
		{
			name:     "-",
			port:     1234,
			portsStr: "22,80,443,1000-2000,8080",
			expected: true,
		},
		{
			name:     "",
			port:     3000,
			portsStr: "22,80,443,1000-2000,8080",
			expected: false,
		},
		{
			name:     "",
			port:     80,
			portsStr: "",
			expected: false,
		},
		{
			name:     "",
			port:     443,
			portsStr: "80, 443, 8080",
			expected: true,
		},
		{
			name:     "Nmap-GetRequest",
			port:     8080,
			portsStr: "80,81,82,83,84,85,86,87,88,89,90,280,443,591,593,623,664,777,808,832,888,901,981,1010,1080,1100,1241,1311,1352,1434,1944,2301,2381,2574,3000,3128,3268,4000,4001,4002,4100,4444,5000,5050,5432,5555,5800,5801,5802,5803,6080,7000,7001,7002,7103,7201,7777,7778,8000,8001,8002,8003,8006,8008,8009,8014,8042,8080,8081,8082,8083,8084,8085,8087,8088,8089,8090,8091,8100,8118,8123,8172,8180,8181,8200,8222,8243,8280,8281,8333,8383,8400,8443,8500,8509,8787,8800,8888,8899,8983,9000,9001,9002,9080,9090,9091,9100,9200,9443,9990,9999,10000,10443,12443,16080,18091,18092,20720,28017",
			expected: true,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			result := PortInRange(tt.port, tt.portsStr)
			if result != tt.expected {
				t.Errorf("PortInRange(%d, %q) = %v, want %v", tt.port, tt.portsStr, result, tt.expected)
			}
		})
	}
}

func TestGetProbesForPort(t *testing.T) {
	//  VScan
	InitializeGlobalVScan()
	v := GetGlobalVScan()

	//
	// SSH(22)  MySQL(3306)  nmap  ports
	//  NULL  banner
	tests := []struct {
		port        int
		expectFound bool
		description string
	}{
		{port: 80, expectFound: true, description: "HTTP"},
		{port: 22, expectFound: false, description: "SSHNULLports"},
		{port: 443, expectFound: true, description: "HTTPS"},
		{port: 3306, expectFound: false, description: "MySQLNULLports"},
		{port: 1, expectFound: true, description: "1GetRequestHelp"},
	}

	for _, tt := range tests {
		t.Run(tt.description, func(t *testing.T) {
			probes := v.GetProbesForPort(tt.port)
			if tt.expectFound && len(probes) == 0 {
				t.Errorf(" %d:  %d ", tt.port, len(probes))
			}
			if len(probes) > 0 {
				t.Logf(" %d:  %d ", tt.port, len(probes))
				for i, p := range probes {
					t.Logf("  [%d] %s (rarity=%d)", i+1, p.Name, p.Rarity)
				}
			} else {
				t.Logf(" %d: NULL", tt.port)
			}
		})
	}
}

func TestGetProbesForPort_RaritySorting(t *testing.T) {
	InitializeGlobalVScan()
	v := GetGlobalVScan()

	// 80
	probes := v.GetProbesForPort(80)
	if len(probes) < 2 {
		t.Skip("80")
	}

	//  rarity
	for i := 1; i < len(probes); i++ {
		prev := probes[i-1].Rarity
		curr := probes[i].Rarity
		// 010
		if prev == 0 {
			prev = 10
		}
		if curr == 0 {
			curr = 10
		}
		if prev > curr {
			t.Errorf("rarity: probes[%d].Rarity=%d > probes[%d].Rarity=%d",
				i-1, probes[i-1].Rarity, i, probes[i].Rarity)
		}
	}
}

func TestFilterProbesByIntensity(t *testing.T) {
	//
	probes := []*Probe{
		{Name: "p1", Rarity: 1},
		{Name: "p2", Rarity: 3},
		{Name: "p3", Rarity: 5},
		{Name: "p4", Rarity: 7},
		{Name: "p5", Rarity: 9},
		{Name: "p6", Rarity: 0}, // 0  1
	}

	tests := []struct {
		intensity     int
		expectedCount int
	}{
		{intensity: 1, expectedCount: 2},  // p1, p6
		{intensity: 3, expectedCount: 3},  // p1, p2, p6
		{intensity: 5, expectedCount: 4},  // p1, p2, p3, p6
		{intensity: 7, expectedCount: 5},  // p1, p2, p3, p4, p6
		{intensity: 9, expectedCount: 6},  // all
		{intensity: 0, expectedCount: 5},  // 7 p1, p2, p3, p4, p6
		{intensity: -1, expectedCount: 5}, // 7
		{intensity: 10, expectedCount: 6}, // 9
	}

	for _, tt := range tests {
		t.Run("", func(t *testing.T) {
			result := FilterProbesByIntensity(probes, tt.intensity)
			if len(result) != tt.expectedCount {
				t.Errorf("FilterProbesByIntensity(intensity=%d): got %d probes, want %d",
					tt.intensity, len(result), tt.expectedCount)
			}
		})
	}
}

func TestGetSSLProbesForPort(t *testing.T) {
	InitializeGlobalVScan()
	v := GetGlobalVScan()

	// SSL
	sslPorts := []int{443, 465, 636, 993, 995}
	for _, port := range sslPorts {
		probes := v.GetSSLProbesForPort(port)
		t.Logf("SSL %d:  %d SSL", port, len(probes))
	}
}

func TestGetAllProbesSortedByRarity(t *testing.T) {
	InitializeGlobalVScan()
	v := GetGlobalVScan()

	probes := v.GetAllProbesSortedByRarity()
	if len(probes) == 0 {
		t.Fatal("GetAllProbesSortedByRarity ")
	}

	t.Logf(" %d TCP", len(probes))

	//
	for i := 1; i < len(probes); i++ {
		prev := probes[i-1].Rarity
		curr := probes[i].Rarity
		if prev == 0 {
			prev = 10
		}
		if curr == 0 {
			curr = 10
		}
		if prev > curr {
			t.Errorf("rarity: probes[%d].Rarity=%d > probes[%d].Rarity=%d",
				i-1, probes[i-1].Rarity, i, probes[i].Rarity)
		}
	}

	// 10
	t.Log("10rarity:")
	for i := 0; i < 10 && i < len(probes); i++ {
		t.Logf("  [%d] %s (rarity=%d)", i+1, probes[i].Name, probes[i].Rarity)
	}
}

// TestFallbacksCompilation  fallback
func TestFallbacksCompilation(t *testing.T) {
	InitializeGlobalVScan()
	v := GetGlobalVScan()

	//  NULL
	nullProbe, hasNull := v.ProbesMapKName["NULL"]
	if !hasNull {
		t.Fatal("NULL ")
	}

	//  NULL  fallback
	if nullProbe.Fallbacks[0] == nil {
		t.Error("NULL  Fallbacks[0]  nil")
	} else if nullProbe.Fallbacks[0].Name != "NULL" {
		t.Errorf("NULL  Fallbacks[0]  %s", nullProbe.Fallbacks[0].Name)
	}
	t.Log("✓ NULL  fallback ")

	//  GetRequest TCP fallback
	getReq, hasGetReq := v.ProbesMapKName["GetRequest"]
	if hasGetReq {
		// fallbacks[0]
		if getReq.Fallbacks[0] == nil || getReq.Fallbacks[0].Name != "GetRequest" {
			t.Error("GetRequest  Fallbacks[0] ")
		}
		// fallbacks[1]  NULLTCP
		if getReq.Protocol == "tcp" && getReq.Fallbacks[1] != nil {
			t.Logf("✓ GetRequest (TCP)  Fallbacks[1] = %s", getReq.Fallbacks[1].Name)
		}
	}

	//  fallback
	countWithFallbacks := 0
	countWithNullFallback := 0
	for _, probe := range v.Probes {
		if probe.Fallbacks[0] != nil {
			countWithFallbacks++
		}
		//  TCP  NULL fallback
		if probe.Protocol == "tcp" {
			for i := 0; i < MaxFallbacks+1; i++ {
				if probe.Fallbacks[i] == nil {
					break
				}
				if probe.Fallbacks[i].Name == "NULL" {
					countWithNullFallback++
					break
				}
			}
		}
	}

	t.Logf("✓ %d  fallback ", countWithFallbacks)
	t.Logf("✓ %d  TCP  NULL fallback", countWithNullFallback)
}

// TestFallbacksWithDirective  fallback
func TestFallbacksWithDirective(t *testing.T) {
	InitializeGlobalVScan()
	v := GetGlobalVScan()

	//  fallback
	for _, probe := range v.Probes {
		if probe.Fallback != "" {
			t.Logf(" %s  fallback : %s", probe.Name, probe.Fallback)

			//  fallback
			t.Logf("  Fallbacks :")
			for i := 0; i < MaxFallbacks+1; i++ {
				if probe.Fallbacks[i] == nil {
					break
				}
				t.Logf("    [%d] %s", i, probe.Fallbacks[i].Name)
			}
		}
	}
}
