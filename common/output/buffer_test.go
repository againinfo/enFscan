package output

import (
	"fmt"
	"sync"
	"testing"
)

/*
buffer_test.go - ResultBuffer


1.  -
2.  -
3.  - goroutineAdd
*/

// =============================================================================
//
// =============================================================================

// TestResultBuffer_HostDeduplication
func TestResultBuffer_HostDeduplication(t *testing.T) {
	buf := NewResultBuffer()

	//
	for i := 0; i < 10; i++ {
		buf.Add(&ScanResult{
			Type:   TypeHost,
			Target: "192.168.1.1",
			Status: "alive",
		})
	}

	hosts, _, _, _ := buf.Summary()
	if hosts != 1 {
		t.Errorf("1 %d", hosts)
	}
}

// TestResultBuffer_PortDeduplication
func TestResultBuffer_PortDeduplication(t *testing.T) {
	buf := NewResultBuffer()

	// IP:Port
	for i := 0; i < 5; i++ {
		buf.Add(&ScanResult{
			Type:    TypePort,
			Target:  "192.168.1.1",
			Details: map[string]interface{}{"port": 80},
		})
	}

	//
	buf.Add(&ScanResult{
		Type:    TypePort,
		Target:  "192.168.1.1",
		Details: map[string]interface{}{"port": 443},
	})

	_, ports, _, _ := buf.Summary()
	if ports != 2 {
		t.Errorf("280443 %d", ports)
	}
}

// TestResultBuffer_ServiceDeduplication
func TestResultBuffer_ServiceDeduplication(t *testing.T) {
	buf := NewResultBuffer()

	// Target
	buf.Add(&ScanResult{
		Type:   TypeService,
		Target: "192.168.1.1:80",
		Status: "http",
	})
	buf.Add(&ScanResult{
		Type:   TypeService,
		Target: "192.168.1.1:80",
		Status: "nginx",
	})

	_, _, services, _ := buf.Summary()
	if services != 1 {
		t.Errorf("Target1 %d", services)
	}
}

// TestResultBuffer_VulnDeduplication
func TestResultBuffer_VulnDeduplication(t *testing.T) {
	buf := NewResultBuffer()

	// Target+Status
	for i := 0; i < 3; i++ {
		buf.Add(&ScanResult{
			Type:   TypeVuln,
			Target: "192.168.1.1:445",
			Status: "MS17-010",
		})
	}

	//
	buf.Add(&ScanResult{
		Type:   TypeVuln,
		Target: "192.168.1.1:445",
		Status: "CVE-2020-0796",
	})

	_, _, _, vulns := buf.Summary()
	if vulns != 2 {
		t.Errorf("2 %d", vulns)
	}
}

// =============================================================================
//
// =============================================================================

// TestResultBuffer_CompletenessScore
func TestResultBuffer_CompletenessScore(t *testing.T) {
	buf := NewResultBuffer()

	tests := []struct {
		name          string
		result        *ScanResult
		expectedScore int
	}{
		{
			name:          "Details",
			result:        &ScanResult{Details: nil},
			expectedScore: 0,
		},
		{
			name:          "status",
			result:        &ScanResult{Details: map[string]interface{}{"status": 200}},
			expectedScore: 2,
		},
		{
			name:          "server",
			result:        &ScanResult{Details: map[string]interface{}{"server": "nginx/1.18.0"}},
			expectedScore: 2,
		},
		{
			name:          "title",
			result:        &ScanResult{Details: map[string]interface{}{"title": "Welcome"}},
			expectedScore: 1,
		},
		{
			name:          "-[]string",
			result:        &ScanResult{Details: map[string]interface{}{"fingerprints": []string{"nginx"}}},
			expectedScore: 3,
		},
		{
			name:          "-[]interface{}",
			result:        &ScanResult{Details: map[string]interface{}{"fingerprints": []interface{}{"apache", "php"}}},
			expectedScore: 3,
		},
		{
			name:          "banner",
			result:        &ScanResult{Details: map[string]interface{}{"banner": "SSH-2.0-OpenSSH"}},
			expectedScore: 1,
		},
		{
			name: "",
			result: &ScanResult{
				Details: map[string]interface{}{
					"status":       200,
					"server":       "nginx",
					"title":        "Home",
					"fingerprints": []string{"nginx", "php"},
					"banner":       "test",
				},
			},
			expectedScore: 9, // 2+2+1+3+1
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			score := buf.CalculateCompleteness(tt.result)
			if score != tt.expectedScore {
				t.Errorf(" = %d,  %d", score, tt.expectedScore)
			}
		})
	}
}

// TestResultBuffer_ServiceUpdate
func TestResultBuffer_ServiceUpdate(t *testing.T) {
	buf := NewResultBuffer()

	//
	buf.Add(&ScanResult{
		Type:    TypeService,
		Target:  "192.168.1.1:80",
		Status:  "http",
		Details: map[string]interface{}{},
	})

	//
	buf.Add(&ScanResult{
		Type:   TypeService,
		Target: "192.168.1.1:80",
		Status: "http",
		Details: map[string]interface{}{
			"status":       200,
			"server":       "nginx/1.18.0",
			"title":        "Welcome",
			"fingerprints": []string{"nginx", "php"},
		},
	})

	_, _, services, _ := buf.Summary()
	if services != 1 {
		t.Fatal("1")
	}

	//
	if buf.ServiceResults[0].Details == nil {
		t.Fatal("Detailsnil")
	}
	if buf.ServiceResults[0].Details["server"] != "nginx/1.18.0" {
		t.Error("")
	}
}

// TestResultBuffer_ServiceNoDowngrade
func TestResultBuffer_ServiceNoDowngrade(t *testing.T) {
	buf := NewResultBuffer()

	//
	buf.Add(&ScanResult{
		Type:   TypeService,
		Target: "192.168.1.1:80",
		Status: "http",
		Details: map[string]interface{}{
			"status":       200,
			"server":       "nginx/1.18.0",
			"fingerprints": []string{"nginx"},
		},
	})

	//
	buf.Add(&ScanResult{
		Type:    TypeService,
		Target:  "192.168.1.1:80",
		Status:  "http",
		Details: map[string]interface{}{},
	})

	//
	if buf.ServiceResults[0].Details["server"] != "nginx/1.18.0" {
		t.Error("")
	}
}

// =============================================================================
//
// =============================================================================

// TestResultBuffer_ConcurrentAdd
func TestResultBuffer_ConcurrentAdd(t *testing.T) {
	buf := NewResultBuffer()

	const goroutines = 100
	const resultsPerGoroutine = 100

	var wg sync.WaitGroup
	wg.Add(goroutines)

	for i := 0; i < goroutines; i++ {
		go func(id int) {
			defer wg.Done()
			for j := 0; j < resultsPerGoroutine; j++ {
				// goroutine
				switch j % 4 {
				case 0:
					buf.Add(&ScanResult{
						Type:   TypeHost,
						Target: fmt.Sprintf("192.168.%d.%d", id, j),
					})
				case 1:
					buf.Add(&ScanResult{
						Type:    TypePort,
						Target:  fmt.Sprintf("192.168.%d.%d", id, j),
						Details: map[string]interface{}{"port": j},
					})
				case 2:
					buf.Add(&ScanResult{
						Type:   TypeService,
						Target: fmt.Sprintf("192.168.%d.%d:%d", id, j, j),
					})
				case 3:
					buf.Add(&ScanResult{
						Type:   TypeVuln,
						Target: fmt.Sprintf("192.168.%d.%d", id, j),
						Status: fmt.Sprintf("CVE-%d", j),
					})
				}
			}
		}(i)
	}

	wg.Wait()

	// panic
	hosts, ports, services, vulns := buf.Summary()
	total := hosts + ports + services + vulns

	if total == 0 {
		t.Error("")
	}

	t.Logf(": %d hosts, %d ports, %d services, %d vulns",
		hosts, ports, services, vulns)
}

// TestResultBuffer_ConcurrentSummary
func TestResultBuffer_ConcurrentSummary(t *testing.T) {
	buf := NewResultBuffer()

	//
	for i := 0; i < 100; i++ {
		buf.Add(&ScanResult{
			Type:   TypeHost,
			Target: fmt.Sprintf("192.168.1.%d", i),
		})
	}

	var wg sync.WaitGroup
	wg.Add(100)

	for i := 0; i < 100; i++ {
		go func() {
			defer wg.Done()
			//
			buf.Summary()
			buf.Add(&ScanResult{
				Type:   TypeHost,
				Target: "10.0.0.1",
			})
		}()
	}

	wg.Wait()
	// panic
}

// =============================================================================
//
// =============================================================================

// TestResultBuffer_NilResult nil
func TestResultBuffer_NilResult(t *testing.T) {
	buf := NewResultBuffer()
	buf.Add(nil) // panic

	hosts, ports, services, vulns := buf.Summary()
	if hosts+ports+services+vulns != 0 {
		t.Error("nil")
	}
}

// TestResultBuffer_PortWithoutDetails Details
func TestResultBuffer_PortWithoutDetails(t *testing.T) {
	buf := NewResultBuffer()

	buf.Add(&ScanResult{
		Type:    TypePort,
		Target:  "192.168.1.1",
		Details: nil,
	})

	_, ports, _, _ := buf.Summary()
	if ports != 1 {
		t.Error("Details")
	}
}

// TestResultBuffer_Clear
func TestResultBuffer_Clear(t *testing.T) {
	buf := NewResultBuffer()

	//
	buf.Add(&ScanResult{Type: TypeHost, Target: "192.168.1.1"})
	buf.Add(&ScanResult{Type: TypePort, Target: "192.168.1.1", Details: map[string]interface{}{"port": 80}})
	buf.Add(&ScanResult{Type: TypeService, Target: "192.168.1.1:80"})
	buf.Add(&ScanResult{Type: TypeVuln, Target: "192.168.1.1", Status: "CVE-2021-1234"})

	//
	buf.Clear()

	hosts, ports, services, vulns := buf.Summary()
	if hosts+ports+services+vulns != 0 {
		t.Error("Clear")
	}

	//
	buf.Add(&ScanResult{Type: TypeHost, Target: "10.0.0.1"})
	hosts, _, _, _ = buf.Summary()
	if hosts != 1 {
		t.Error("Clear")
	}
}

// TestResultBuffer_EmptyFingerprints
func TestResultBuffer_EmptyFingerprints(t *testing.T) {
	buf := NewResultBuffer()

	//
	score1 := buf.CalculateCompleteness(&ScanResult{
		Details: map[string]interface{}{"fingerprints": []string{}},
	})
	if score1 != 0 {
		t.Errorf(" %d", score1)
	}

	// interface
	score2 := buf.CalculateCompleteness(&ScanResult{
		Details: map[string]interface{}{"fingerprints": []interface{}{}},
	})
	if score2 != 0 {
		t.Errorf("interface %d", score2)
	}
}

// TestResultBuffer_StatusZero status0
func TestResultBuffer_StatusZero(t *testing.T) {
	buf := NewResultBuffer()

	score := buf.CalculateCompleteness(&ScanResult{
		Details: map[string]interface{}{"status": 0},
	})
	if score != 0 {
		t.Errorf("status0 %d", score)
	}
}
