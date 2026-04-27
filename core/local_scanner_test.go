package core

import (
	"testing"

	"github.com/shadow1ng/fscan/common"
)

// TestNewLocalScanStrategy
func TestNewLocalScanStrategy(t *testing.T) {
	strategy := NewLocalScanStrategy()

	if strategy == nil {
		t.Fatal("NewLocalScanStrategy  nil")
	}

	if strategy.BaseScanStrategy == nil {
		t.Error("BaseScanStrategy ")
	}

	//
	if strategy.filterType != FilterLocal {
		t.Errorf("filterType:  FilterLocal(%d),  %d", FilterLocal, strategy.filterType)
	}

	if strategy.strategyName != "Local Scan" {
		t.Errorf("strategyName: want %q, got %q", "Local Scan", strategy.strategyName)
	}
}

// TestLocalScanStrategy_PrepareTargets PrepareTargets
func TestLocalScanStrategy_PrepareTargets(t *testing.T) {
	strategy := NewLocalScanStrategy()

	tests := []struct {
		name     string
		input    common.HostInfo
		expected int
	}{
		{
			name:     "HostInfo",
			input:    common.HostInfo{},
			expected: 1,
		},
		{
			name: "HostHostInfo",
			input: common.HostInfo{
				Host: "localhost",
			},
			expected: 1,
		},
		{
			name: "HostInfo",
			input: common.HostInfo{
				Host: "127.0.0.1",
				Port: 80,
			},
			expected: 1,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			targets := strategy.PrepareTargets(tt.input)

			//
			if len(targets) != tt.expected {
				t.Errorf("PrepareTargets()  = %d,  %d", len(targets), tt.expected)
			}

			//
			if len(targets) > 0 {
				if targets[0].Host != tt.input.Host {
					t.Errorf("targets[0].Host = %q,  %q", targets[0].Host, tt.input.Host)
				}
				if targets[0].Port != tt.input.Port {
					t.Errorf("targets[0].Port = %q,  %q", targets[0].Port, tt.input.Port)
				}
			}
		})
	}
}

// TestLocalScanStrategy_PrepareTargets_ImmutabilityCheck PrepareTargets
func TestLocalScanStrategy_PrepareTargets_ImmutabilityCheck(t *testing.T) {
	strategy := NewLocalScanStrategy()

	original := common.HostInfo{
		Host: "192.168.1.1",
		Port: 22,
	}

	//
	originalHost := original.Host
	originalPort := original.Port

	// PrepareTargets
	targets := strategy.PrepareTargets(original)

	//
	if original.Host != originalHost {
		t.Errorf(": original.Host = %q,  %q", original.Host, originalHost)
	}
	if original.Port != originalPort {
		t.Errorf(": original.Port = %d,  %d", original.Port, originalPort)
	}

	//
	if len(targets) != 1 {
		t.Fatalf("targets = %d,  1", len(targets))
	}

	if targets[0].Host != originalHost {
		t.Errorf("targets[0].Host = %q,  %q", targets[0].Host, originalHost)
	}
}

// TestLocalScanStrategy_TypeAssertion
func TestLocalScanStrategy_TypeAssertion(t *testing.T) {
	strategy := NewLocalScanStrategy()

	//
	if strategy.BaseScanStrategy == nil {
		t.Error("LocalScanStrategy  BaseScanStrategy")
	}

	// BaseScanStrategy
	err := strategy.ValidateConfiguration()
	if err != nil {
		t.Errorf("ValidateConfiguration()  nil, : %v", err)
	}
}

// TestLocalScanStrategy_FieldAccess
func TestLocalScanStrategy_FieldAccess(t *testing.T) {
	strategy := NewLocalScanStrategy()

	// BaseScanStrategy
	if strategy.strategyName == "" {
		t.Error("strategyName ")
	}

	if strategy.filterType != FilterLocal {
		t.Errorf("filterType  FilterLocal,  %d", strategy.filterType)
	}
}
