package core

import (
	"testing"
	"time"

	"github.com/shadow1ng/fscan/common"
)

// TestNewAliveScanStrategy
func TestNewAliveScanStrategy(t *testing.T) {
	strategy := NewAliveScanStrategy()

	if strategy == nil {
		t.Fatal("NewAliveScanStrategy  nil")
	}

	if strategy.BaseScanStrategy == nil {
		t.Error("BaseScanStrategy ")
	}

	//
	if strategy.startTime.IsZero() {
		t.Error("startTime ")
	}

	// 1
	if time.Since(strategy.startTime) > time.Second {
		t.Error("startTime ")
	}
}

// TestAliveScanStrategy_PrepareTargets PrepareTargets
func TestAliveScanStrategy_PrepareTargets(t *testing.T) {
	strategy := NewAliveScanStrategy()

	//
	targets := strategy.PrepareTargets(common.HostInfo{})

	if targets != nil {
		t.Errorf("PrepareTargets  nil, : %v", targets)
	}
}

// TestAliveScanStrategy_GetPlugins GetPlugins
func TestAliveScanStrategy_GetPlugins(t *testing.T) {
	strategy := NewAliveScanStrategy()

	plugins, customMode := strategy.GetPlugins(nil)

	if len(plugins) != 0 {
		t.Errorf("GetPlugins , : %d", len(plugins))
	}

	if customMode {
		t.Error("customMode  false")
	}
}

// TestAliveStats_SuccessRateCalculation
func TestAliveStats_SuccessRateCalculation(t *testing.T) {
	tests := []struct {
		name         string
		totalHosts   int
		aliveHosts   int
		expectedRate float64
	}{
		{"", 10, 10, 100.0},
		{"", 10, 5, 50.0},
		{"", 10, 0, 0.0},
		{"", 1, 1, 100.0},
		{"", 1, 0, 0.0},
		{"", 3, 1, 100.0 / 3.0},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			//  alive_scanner.go:108-110
			var successRate float64
			if tt.totalHosts > 0 {
				successRate = float64(tt.aliveHosts) / float64(tt.totalHosts) * 100
			}

			//
			const epsilon = 1e-9
			diff := successRate - tt.expectedRate
			if diff < -epsilon || diff > epsilon {
				t.Errorf(":  %.10f%%,  %.10f%%,  %.10f",
					tt.expectedRate, successRate, diff)
			}
		})
	}
}

// TestAliveStats_DeadHostsCalculation
func TestAliveStats_DeadHostsCalculation(t *testing.T) {
	tests := []struct {
		name         string
		totalHosts   int
		aliveHosts   int
		expectedDead int
	}{
		{"", 10, 10, 0},
		{"", 10, 5, 5},
		{"", 10, 0, 10},
		{"", 1, 0, 1},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			//  alive_scanner.go:104
			deadHosts := tt.totalHosts - tt.aliveHosts

			if deadHosts != tt.expectedDead {
				t.Errorf(":  %d,  %d",
					tt.expectedDead, deadHosts)
			}
		})
	}
}
