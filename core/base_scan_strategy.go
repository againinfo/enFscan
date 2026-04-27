package core

import (
	"fmt"
	"os"
	"sort"
	"strings"

	"github.com/shadow1ng/fscan/common"
	"github.com/shadow1ng/fscan/common/i18n"
	"github.com/shadow1ng/fscan/plugins"
)

// PluginFilterType
type PluginFilterType int

const (
	// FilterNone
	FilterNone PluginFilterType = iota
	// FilterLocal
	FilterLocal
	// FilterService
	FilterService
	// FilterWeb Web
	FilterWeb
)

// BaseScanStrategy
type BaseScanStrategy struct {
	strategyName string
	filterType   PluginFilterType
}

// NewBaseScanStrategy
func NewBaseScanStrategy(name string, filterType PluginFilterType) *BaseScanStrategy {
	return &BaseScanStrategy{
		strategyName: name,
		filterType:   filterType,
	}
}

// GetPlugins
func (b *BaseScanStrategy) GetPlugins(config *common.Config) ([]string, bool) {
	scanMode := config.Mode
	// "all"
	if scanMode != "" && scanMode != "all" {
		requestedPlugins := parsePluginList(scanMode)
		if len(requestedPlugins) == 0 {
			requestedPlugins = []string{scanMode}
		}

		//
		var validPlugins []string
		var missingPlugins []string
		for _, name := range requestedPlugins {
			if b.pluginExists(name) {
				validPlugins = append(validPlugins, name)
			} else {
				missingPlugins = append(missingPlugins, name)
			}
		}

		//
		// fmt.Fprintfstderr
		for _, name := range missingPlugins {
			errMsg := i18n.Tr("scan_plugin_not_found", name)
			fmt.Fprintf(os.Stderr, "[ERROR] %s\n", errMsg)
		}

		return validPlugins, true
	}

	// "all"
	return b.getPluginsByFilterType(), false
}

// IsPluginApplicableByName
func (b *BaseScanStrategy) IsPluginApplicableByName(pluginName string, targetHost string, targetPort int, isCustomMode bool, config *common.Config) bool {
	//
	if !b.pluginExists(pluginName) {
		return false
	}

	//
	return b.isPluginApplicableToPortWithHost(pluginName, targetHost, targetPort) && b.isPluginPassesFilterType(pluginName, isCustomMode, config)
}

func (b *BaseScanStrategy) pluginExists(pluginName string) bool {
	return plugins.Exists(pluginName)
}

func (b *BaseScanStrategy) getPluginPorts(pluginName string) []int {
	return plugins.GetPluginPorts(pluginName)
}

func (b *BaseScanStrategy) isWebPlugin(pluginName string) bool {
	return plugins.HasType(pluginName, plugins.PluginTypeWeb)
}

func (b *BaseScanStrategy) isLocalPlugin(pluginName string) bool {
	return plugins.HasType(pluginName, plugins.PluginTypeLocal)
}

func (b *BaseScanStrategy) isLocalPluginExplicitlySpecified(pluginName string, config *common.Config) bool {
	return config.LocalPlugin == pluginName
}

// isPluginApplicableToPortWithHost
func (b *BaseScanStrategy) isPluginApplicableToPortWithHost(pluginName string, targetHost string, targetPort int) bool {
	if b.isWebPlugin(pluginName) {
		return IsMarkedWebService(targetHost, targetPort)
	}

	pluginPorts := b.getPluginPorts(pluginName)

	//
	if len(pluginPorts) == 0 {
		return true
	}

	//
	if targetPort > 0 {
		for _, port := range pluginPorts {
			if port == targetPort {
				return true
			}
		}
	}

	return false
}

func (b *BaseScanStrategy) isPluginApplicableToPort(pluginName string, targetPort int) bool {
	return b.isPluginApplicableToPortWithHost(pluginName, "", targetPort)
}

// isPluginPassesFilterType
func (b *BaseScanStrategy) isPluginPassesFilterType(pluginName string, isCustomMode bool, config *common.Config) bool {
	//
	if isCustomMode {
		return true
	}

	//
	switch b.filterType {
	case FilterLocal:
		// -local
		if b.isLocalPlugin(pluginName) {
			return b.isLocalPluginExplicitlySpecified(pluginName, config)
		}
		return false
	case FilterService:
		//
		return !b.isLocalPlugin(pluginName)
	case FilterWeb:
		// WebWeb
		return b.isWebPlugin(pluginName)
	default:
		//
		if b.isLocalPlugin(pluginName) {
			return b.isLocalPluginExplicitlySpecified(pluginName, config)
		}
		return true
	}
}

// LogPluginInfo
func (b *BaseScanStrategy) LogPluginInfo(config *common.Config) {
	allPlugins, isCustomMode := b.GetPlugins(config)

	var prefix string
	switch b.filterType {
	case FilterLocal:
		prefix = i18n.GetText("concurrency_local_plugin")
	case FilterService:
		prefix = i18n.GetText("concurrency_service_plugin")
	case FilterWeb:
		prefix = i18n.GetText("concurrency_web_plugin")
	default:
		prefix = i18n.GetText("concurrency_plugin")
	}

	//
	_ = allPlugins
	_ = isCustomMode
	_ = prefix
}

// formatPluginList 5
func formatPluginList(plugins []string) string {
	if len(plugins) <= 5 {
		return strings.Join(plugins, ", ")
	}
	return fmt.Sprintf("%s ... %d", strings.Join(plugins[:5], ", "), len(plugins))
}

// ValidateConfiguration
func (b *BaseScanStrategy) ValidateConfiguration() error {
	return nil
}

// LogScanStart
func (b *BaseScanStrategy) LogScanStart() {
	//
	// /Web
	switch b.filterType {
	case FilterLocal:
		common.LogInfo(i18n.GetText("start_local_scan"))
	case FilterWeb:
		common.LogInfo(i18n.GetText("start_web_scan"))
	}
}

// getPluginsByFilterType
func (b *BaseScanStrategy) getPluginsByFilterType() []string {
	allPlugins := plugins.All()
	var filteredPlugins []string

	switch b.filterType {
	case FilterLocal:
		//
		for _, pluginName := range allPlugins {
			if b.isLocalPlugin(pluginName) {
				filteredPlugins = append(filteredPlugins, pluginName)
			}
		}
	case FilterService:
		// Web
		for _, pluginName := range allPlugins {
			if !b.isLocalPlugin(pluginName) {
				filteredPlugins = append(filteredPlugins, pluginName)
			}
		}
	case FilterWeb:
		// WebWeb
		for _, pluginName := range allPlugins {
			if b.isWebPlugin(pluginName) {
				filteredPlugins = append(filteredPlugins, pluginName)
			}
		}
		//  webtitle  webpoc
		sort.Slice(filteredPlugins, func(i, j int) bool {
			// webtitle  webpoc
			if filteredPlugins[i] == "webtitle" {
				return true
			}
			if filteredPlugins[j] == "webtitle" {
				return false
			}
			if filteredPlugins[i] == "webpoc" {
				return false
			}
			if filteredPlugins[j] == "webpoc" {
				return true
			}
			//
			return filteredPlugins[i] < filteredPlugins[j]
		})
	default:
		//
		filteredPlugins = allPlugins
	}

	return filteredPlugins
}

// parsePluginList
func parsePluginList(pluginStr string) []string {
	if pluginStr == "" {
		return []string{}
	}

	//
	plugins := strings.Split(pluginStr, ",")
	result := []string{} // nil
	for _, plugin := range plugins {
		plugin = strings.TrimSpace(plugin)
		if plugin != "" {
			result = append(result, plugin)
		}
	}
	return result
}
