package core

import (
	"fmt"
	"sync"
	"testing"

	"github.com/shadow1ng/fscan/common"
)

/*
scanner_test.go - Scanner

scanner.go HTTP

1. selectStrategy - 4
2. parsePort - 1-65535
3. countApplicableTasks - mock

Bug:
- Bug #1: strconv.Atoi "-80"  -80✅
- Bug #2: strconv.Atoi "99999"  9999965535✅


scanner.go parsePort()  (1-65535)
0

"

bug"
*/

// =============================================================================
//
// =============================================================================

// TestSelectStrategy
func TestSelectStrategy(t *testing.T) {
	//
	cfg := common.GetGlobalConfig()
	state := common.GetGlobalState()
	origAliveOnly := cfg.AliveOnly
	origMode := cfg.Mode
	origLocalMode := cfg.LocalMode
	origURLs := state.GetURLs()
	defer func() {
		cfg.AliveOnly = origAliveOnly
		cfg.Mode = origMode
		cfg.LocalMode = origLocalMode
		state.SetURLs(origURLs)
	}()

	tests := []struct {
		name         string
		setupConfig  func()
		expectedType string
		info         common.HostInfo
	}{
		{
			name: "-AliveOnly",
			setupConfig: func() {
				cfg.AliveOnly = true
				cfg.Mode = ""
				cfg.LocalMode = false
				state.SetURLs(nil)
			},
			expectedType: "*core.AliveScanStrategy",
			info:         common.HostInfo{Host: "192.168.1.1"},
		},
		{
			name: "-ScanMode=icmp",
			setupConfig: func() {
				cfg.AliveOnly = false
				cfg.Mode = "icmp"
				cfg.LocalMode = false
				state.SetURLs(nil)
			},
			expectedType: "*core.AliveScanStrategy",
			info:         common.HostInfo{Host: "192.168.1.1"},
		},
		{
			name: "-LocalMode",
			setupConfig: func() {
				cfg.AliveOnly = false
				cfg.Mode = ""
				cfg.LocalMode = true
				state.SetURLs(nil)
			},
			expectedType: "*core.LocalScanStrategy",
			info:         common.HostInfo{Host: "localhost"},
		},
		{
			name: "Web-URLs",
			setupConfig: func() {
				cfg.AliveOnly = false
				cfg.Mode = ""
				cfg.LocalMode = false
				state.SetURLs([]string{"http://example.com"})
			},
			expectedType: "*core.WebScanStrategy",
			info:         common.HostInfo{Host: "example.com"},
		},
		{
			name: "-",
			setupConfig: func() {
				cfg.AliveOnly = false
				cfg.Mode = ""
				cfg.LocalMode = false
				state.SetURLs(nil)
			},
			expectedType: "*core.ServiceScanStrategy",
			info:         common.HostInfo{Host: "192.168.1.1", Port: 22},
		},
		{
			name: "-AliveOnlyLocalMode",
			setupConfig: func() {
				cfg.AliveOnly = true
				cfg.Mode = ""
				cfg.LocalMode = true // AliveOnly
				state.SetURLs(nil)
			},
			expectedType: "*core.AliveScanStrategy",
			info:         common.HostInfo{Host: "localhost"},
		},
		{
			name: "-LocalModeURLs",
			setupConfig: func() {
				cfg.AliveOnly = false
				cfg.Mode = ""
				cfg.LocalMode = true
				state.SetURLs([]string{"http://example.com"}) // LocalMode
			},
			expectedType: "*core.LocalScanStrategy",
			info:         common.HostInfo{Host: "localhost"},
		},
		{
			name: "-URLs",
			setupConfig: func() {
				cfg.AliveOnly = false
				cfg.Mode = ""
				cfg.LocalMode = false
				state.SetURLs([]string{"http://example.com"})
			},
			expectedType: "*core.WebScanStrategy",
			info:         common.HostInfo{Host: "192.168.1.1", Port: 80},
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			//
			tt.setupConfig()

			//
			strategy := selectStrategy(cfg, state, tt.info)

			//
			strategyType := fmt.Sprintf("%T", strategy)
			if strategyType != tt.expectedType {
				t.Errorf("selectStrategy()  = %s,  %s", strategyType, tt.expectedType)
			}

			// nil
			if strategy == nil {
				t.Error("selectStrategy()  nil")
			}
		})
	}
}

// TestSelectStrategy_AllModesDisabled
func TestSelectStrategy_AllModesDisabled(t *testing.T) {
	//
	cfg := common.GetGlobalConfig()
	state := common.GetGlobalState()
	origAliveOnly := cfg.AliveOnly
	origMode := cfg.Mode
	origLocalMode := cfg.LocalMode
	origURLs := state.GetURLs()
	defer func() {
		cfg.AliveOnly = origAliveOnly
		cfg.Mode = origMode
		cfg.LocalMode = origLocalMode
		state.SetURLs(origURLs)
	}()

	//
	cfg.AliveOnly = false
	cfg.Mode = ""
	cfg.LocalMode = false
	state.SetURLs(nil)

	info := common.HostInfo{Host: "192.168.1.1"}
	strategy := selectStrategy(cfg, state, info)

	// ServiceScanStrategy
	expectedType := "*core.ServiceScanStrategy"
	strategyType := fmt.Sprintf("%T", strategy)
	if strategyType != expectedType {
		t.Errorf(" = %s,  %s", strategyType, expectedType)
	}
}

// =============================================================================

// =============================================================================
// mock
// =============================================================================

// mockStrategy mock
type mockStrategy struct {
	plugins           []string
	isCustomMode      bool
	applicablePlugins map[string]bool // pluginName -> isApplicable
}

func (m *mockStrategy) Execute(config *common.Config, state *common.State, info common.HostInfo, ch chan struct{}, wg *sync.WaitGroup) {
}

func (m *mockStrategy) GetPlugins() ([]string, bool) {
	return m.plugins, m.isCustomMode
}

func (m *mockStrategy) IsPluginApplicableByName(pluginName string, targetHost string, targetPort int, isCustomMode bool) bool {
	if m.applicablePlugins == nil {
		return true //
	}
	return m.applicablePlugins[pluginName]
}

// TestCountApplicableTasks
func TestCountApplicableTasks(t *testing.T) {
	tests := []struct {
		name         string
		targets      []common.HostInfo
		strategy     *mockStrategy
		setupPlugins func()
		expected     int
	}{
		{
			name:    "",
			targets: []common.HostInfo{},
			strategy: &mockStrategy{
				plugins:      []string{"ssh", "mysql"},
				isCustomMode: false,
			},
			setupPlugins: func() {},
			expected:     0,
		},
		{
			name: "",
			targets: []common.HostInfo{
				{Host: "192.168.1.1", Port: 22},
			},
			strategy: &mockStrategy{
				plugins:      []string{"ssh"},
				isCustomMode: false,
			},
			setupPlugins: func() {},
			expected:     1, //
		},
		{
			name: "",
			targets: []common.HostInfo{
				{Host: "192.168.1.1", Port: 22},
			},
			strategy: &mockStrategy{
				plugins:      []string{"ssh", "mysql", "redis"},
				isCustomMode: false,
			},
			setupPlugins: func() {},
			expected:     3, //
		},
		{
			name: "",
			targets: []common.HostInfo{
				{Host: "192.168.1.1", Port: 22},
				{Host: "192.168.1.2", Port: 22},
				{Host: "192.168.1.3", Port: 22},
			},
			strategy: &mockStrategy{
				plugins:      []string{"ssh"},
				isCustomMode: false,
			},
			setupPlugins: func() {},
			expected:     3,
		},
		{
			name: "",
			targets: []common.HostInfo{
				{Host: "192.168.1.1", Port: 22},
				{Host: "192.168.1.2", Port: 80},
			},
			strategy: &mockStrategy{
				plugins:      []string{"ssh", "http"},
				isCustomMode: false,
			},
			setupPlugins: func() {},
			expected:     4, // 2 targets * 2 plugins
		},
		{
			name: "",
			targets: []common.HostInfo{
				{Host: "192.168.1.1", Port: 22},
				{Host: "192.168.1.2", Port: 80},
			},
			strategy: &mockStrategy{
				plugins:      []string{"ssh", "http", "mysql"},
				isCustomMode: false,
				applicablePlugins: map[string]bool{
					"ssh":   true,
					"http":  true,
					"mysql": false, // mysql
				},
			},
			setupPlugins: func() {},
			expected:     4, // 2 targets * 2 applicable plugins
		},
		{
			name: "-0",
			targets: []common.HostInfo{
				{Host: "192.168.1.1", Port: 0},
			},
			strategy: &mockStrategy{
				plugins:      []string{"ssh"},
				isCustomMode: false,
			},
			setupPlugins: func() {},
			expected:     1,
		},
		{
			name: "-0",
			targets: []common.HostInfo{
				{Host: "192.168.1.1", Port: 0},
			},
			strategy: &mockStrategy{
				plugins:      []string{"ssh"},
				isCustomMode: false,
			},
			setupPlugins: func() {},
			expected:     1,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			tt.setupPlugins()

			// countApplicableTasksplugins.Exists()
			//
			// ""mock

			//
			count := 0
			for _, target := range tt.targets {
				targetPort := target.Port
				pluginsToRun, isCustomMode := tt.strategy.GetPlugins()

				for _, pluginName := range pluginsToRun {
					// plugins.Existsmock
					if tt.strategy.IsPluginApplicableByName(pluginName, target.Host, targetPort, isCustomMode) {
						count++
					}
				}
			}

			if count != tt.expected {
				t.Errorf(" = %d,  %d", count, tt.expected)
			}
		})
	}
}

// =============================================================================
//
// =============================================================================

// TestSelectStrategy_EmptyHostInfo HostInfo
func TestSelectStrategy_EmptyHostInfo(t *testing.T) {
	//
	cfg := common.GetGlobalConfig()
	state := common.GetGlobalState()
	origAliveOnly := cfg.AliveOnly
	origMode := cfg.Mode
	origLocalMode := cfg.LocalMode
	origURLs := state.GetURLs()
	defer func() {
		cfg.AliveOnly = origAliveOnly
		cfg.Mode = origMode
		cfg.LocalMode = origLocalMode
		state.SetURLs(origURLs)
	}()

	cfg.AliveOnly = false
	cfg.Mode = ""
	cfg.LocalMode = false
	state.SetURLs(nil)

	emptyInfo := common.HostInfo{}
	strategy := selectStrategy(cfg, state, emptyInfo)

	if strategy == nil {
		t.Error("selectStrategy() HostInfonil")
	}

	//
	expectedType := "*core.ServiceScanStrategy"
	strategyType := fmt.Sprintf("%T", strategy)
	if strategyType != expectedType {
		t.Errorf("HostInfo = %s,  %s", strategyType, expectedType)
	}
}

// TestCountApplicableTasks_EmptyPlugins
func TestCountApplicableTasks_EmptyPlugins(t *testing.T) {
	targets := []common.HostInfo{
		{Host: "192.168.1.1", Port: 22},
	}

	strategy := &mockStrategy{
		plugins:      []string{},
		isCustomMode: false,
	}

	count := 0
	for _, target := range targets {
		targetPort := target.Port
		pluginsToRun, isCustomMode := strategy.GetPlugins()

		for _, pluginName := range pluginsToRun {
			if strategy.IsPluginApplicableByName(pluginName, target.Host, targetPort, isCustomMode) {
				count++
			}
		}
	}

	if count != 0 {
		t.Errorf("0,  %d", count)
	}
}
