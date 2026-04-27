package core

/*
service_probe_strategy_test.go - SmartProbeStrategy


1.  -  Probe.Ports  Rarity
2.  -  TotalWaitMS
3. NULL  -  NULL


- IO
*/

import (
	"testing"
	"time"

	"github.com/shadow1ng/fscan/common"
	"github.com/shadow1ng/fscan/core/portfinger"
)

// =============================================================================
// 1 Probe.Ports
// =============================================================================

// TestNewStrategy_ProbePortsUsed  Probe.Ports
func TestNewStrategy_ProbePortsUsed(t *testing.T) {
	v := portfinger.GetGlobalVScan()

	// 80
	probes := v.GetProbesForPort(80)
	if len(probes) == 0 {
		t.Error(" 80 ")
	}

	//  GetRequest
	found := false
	for _, p := range probes {
		if p.Name == "GetRequest" {
			found = true
			t.Logf("✓ GetRequest  80  (rarity=%d)", p.Rarity)
			break
		}
	}
	if !found {
		t.Error("GetRequest  80 ")
	}
}

// TestNewStrategy_RaritySorting  Rarity
func TestNewStrategy_RaritySorting(t *testing.T) {
	v := portfinger.GetGlobalVScan()

	probes := v.GetProbesForPort(80)
	if len(probes) < 2 {
		t.Skip(" 80 ")
	}

	//  rarity
	for i := 1; i < len(probes); i++ {
		prev := probes[i-1].Rarity
		curr := probes[i].Rarity
		// 0  10
		if prev == 0 {
			prev = 10
		}
		if curr == 0 {
			curr = 10
		}
		if prev > curr {
			t.Errorf(" rarity : [%d]=%d > [%d]=%d",
				i-1, probes[i-1].Rarity, i, probes[i].Rarity)
		}
	}

	t.Logf("✓  80  %d  rarity ", len(probes))
}

// =============================================================================
// 2SSL
// =============================================================================

// TestSSLProbes_Port443  443  SSL
func TestSSLProbes_Port443(t *testing.T) {
	v := portfinger.GetGlobalVScan()

	//  ports  443
	probes := v.GetProbesForPort(443)
	t.Logf(" 443  ports : %d ", len(probes))

	//  sslports  443
	sslProbes := v.GetSSLProbesForPort(443)
	t.Logf(" 443  sslports : %d ", len(sslProbes))

	//  SSL
	if len(probes) == 0 && len(sslProbes) == 0 {
		t.Error(" 443 ")
	}

	//  TLSSessionReq
	for _, p := range probes {
		if p.Name == "TLSSessionReq" {
			t.Logf("✓ TLSSessionReq  ports ")
			return
		}
	}
	for _, p := range sslProbes {
		if p.Name == "TLSSessionReq" {
			t.Logf("✓ TLSSessionReq  sslports ")
			return
		}
	}
}

// =============================================================================
// 3Intensity
// =============================================================================

// TestIntensityFilter  intensity
func TestIntensityFilter(t *testing.T) {
	//
	probes := []*portfinger.Probe{
		{Name: "p1", Rarity: 1},
		{Name: "p2", Rarity: 5},
		{Name: "p3", Rarity: 9},
	}

	// intensity=5  rarity=9
	filtered := portfinger.FilterProbesByIntensity(probes, 5)
	if len(filtered) != 2 {
		t.Errorf("intensity=5  2  %d", len(filtered))
	}

	//  rarity=9
	for _, p := range filtered {
		if p.Rarity > 5 {
			t.Errorf("rarity=%d  intensity=5 ", p.Rarity)
		}
	}

	t.Log("✓ Intensity ")
}

// =============================================================================
// 4Scanner
// =============================================================================

// TestSmartPortInfoScanner_Creation  Scanner
func TestSmartPortInfoScanner_Creation(t *testing.T) {
	config := common.GetGlobalConfig()
	if config == nil {
		config = &common.Config{}
		config.PortMap = make(map[int][]string)
	}

	//  nil
	scanner := NewSmartPortInfoScanner("127.0.0.1", 80, nil, 3*time.Second, config)

	if scanner == nil {
		t.Fatal("Scanner ")
	}

	if scanner.Port != 80 {
		t.Errorf(":  80,  %d", scanner.Port)
	}

	t.Log("✓ Scanner ")
}

// =============================================================================
// 5
// =============================================================================

// TestDefaultConstants
func TestDefaultConstants(t *testing.T) {
	//
	if defaultTotalWaitMS != 6000 {
		t.Errorf("defaultTotalWaitMS  6000 %d", defaultTotalWaitMS)
	}

	//  intensity
	if defaultIntensity != 7 {
		t.Errorf("defaultIntensity  7 %d", defaultIntensity)
	}

	t.Logf("✓ : TotalWaitMS=%d, Intensity=%d", defaultTotalWaitMS, defaultIntensity)
}

// =============================================================================
// 6
// =============================================================================

// TestPortInRange
func TestPortInRange(t *testing.T) {
	tests := []struct {
		port     int
		portsStr string
		expected bool
	}{
		{80, "80", true},
		{80, "80,443", true},
		{8080, "8000-9000", true},
		{7999, "8000-9000", false},
		{443, "80,443,8080", true},
		{22, "80,443,8080", false},
	}

	for _, tt := range tests {
		result := portfinger.PortInRange(tt.port, tt.portsStr)
		if result != tt.expected {
			t.Errorf("PortInRange(%d, %q) = %v, want %v",
				tt.port, tt.portsStr, result, tt.expected)
		}
	}

	t.Log("✓ ")
}

// =============================================================================
// 7
// =============================================================================

// TestRealWorldScenario_CommonPorts
func TestRealWorldScenario_CommonPorts(t *testing.T) {
	v := portfinger.GetGlobalVScan()

	scenarios := []struct {
		port        int
		description string
	}{
		{80, "HTTP"},
		{443, "HTTPS"},
		{8080, "HTTP-Alt"},
		{8443, "HTTPS-Alt"},
	}

	for _, s := range scenarios {
		probes := v.GetProbesForPort(s.port)
		sslProbes := v.GetSSLProbesForPort(s.port)
		total := len(probes) + len(sslProbes)

		t.Logf(" %d (%s): ports=%d, sslports=%d, =%d",
			s.port, s.description, len(probes), len(sslProbes), total)
	}
}
