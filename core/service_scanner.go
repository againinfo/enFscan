package core

import (
	"fmt"
	"strconv"
	"strings"
	"sync"

	"github.com/shadow1ng/fscan/common"
	"github.com/shadow1ng/fscan/common/i18n"
	"github.com/shadow1ng/fscan/common/parsers"
)

// ServiceScanStrategy
type ServiceScanStrategy struct {
	*BaseScanStrategy
}

// NewServiceScanStrategy
func NewServiceScanStrategy() *ServiceScanStrategy {
	return &ServiceScanStrategy{
		BaseScanStrategy: NewBaseScanStrategy("", FilterService),
	}
}

// LogPluginInfo
func (s *ServiceScanStrategy) LogPluginInfo(config *common.Config) {
	//
	//
	ports := common.GetFlagVars().Ports
	if ports == "" || ports == "all" {
		//
		s.BaseScanStrategy.LogPluginInfo(config)
	} else {
		//
		s.showPluginsForSpecifiedPorts(config)
	}
}

// showPluginsForSpecifiedPorts
func (s *ServiceScanStrategy) showPluginsForSpecifiedPorts(config *common.Config) {
	allPlugins, isCustomMode := s.GetPlugins(config)

	//
	ports := s.parsePortList(common.GetFlagVars().Ports)
	if len(ports) == 0 {
		s.BaseScanStrategy.LogPluginInfo(config)
		return
	}

	//
	pluginSet := make(map[string]struct{}, len(allPlugins))
	for _, port := range ports {
		for _, pluginName := range allPlugins {
			if s.pluginExists(pluginName) {
				if s.isPluginApplicableToPort(pluginName, port) && s.isPluginPassesFilterType(pluginName, isCustomMode, config) {
					pluginSet[pluginName] = struct{}{}
				}
			}
		}
	}

	//
	var applicablePlugins []string
	for pluginName := range pluginSet {
		applicablePlugins = append(applicablePlugins, pluginName)
	}

	//
	if len(applicablePlugins) > 0 {
		pluginStr := formatPluginList(applicablePlugins)
		if isCustomMode {
			common.LogInfo(i18n.Tr("service_plugin_custom", pluginStr))
		} else {
			common.LogInfo(i18n.Tr("service_plugin_info", pluginStr))
		}
	} else {
		common.LogInfo(i18n.GetText("service_plugin_none"))
	}
}

// parsePortList
func (s *ServiceScanStrategy) parsePortList(portStr string) []int {
	if portStr == "" || portStr == "all" {
		return []int{}
	}

	ports := []int{} // nil
	parts := strings.Split(portStr, ",")
	for _, part := range parts {
		part = strings.TrimSpace(part)
		if port, err := strconv.Atoi(part); err == nil {
			//  1-65535 scanner.go  parsePort
			if port >= 1 && port <= 65535 {
				ports = append(ports, port)
			} else {
				common.LogError(i18n.Tr("port_out_of_range", port))
			}
		}
	}
	return ports
}

// Name
func (s *ServiceScanStrategy) Name() string {
	return i18n.GetText("scan_strategy_service_name")
}

// Description
func (s *ServiceScanStrategy) Description() string {
	return i18n.GetText("scan_strategy_service_desc")
}

// Execute
func (s *ServiceScanStrategy) Execute(config *common.Config, state *common.State, info common.HostInfo, ch chan struct{}, wg *sync.WaitGroup) {
	//  -h  -hf
	fv := common.GetFlagVars()
	if info.Host == "" && fv.HostsFile == "" {
		common.LogError(i18n.GetText("parse_error_target_empty"))
		return
	}

	//
	s.LogScanStart()

	//
	if err := s.ValidateConfiguration(); err != nil {
		common.LogError(err.Error())
		return
	}

	//
	s.LogPluginInfo(config)

	//
	s.performHostScan(config, state, info, ch, wg)
}

// performHostScan
func (s *ServiceScanStrategy) performHostScan(config *common.Config, state *common.State, info common.HostInfo, ch chan struct{}, wg *sync.WaitGroup) {
	//
	targetInfos, err := s.discoverTargets(info.Host, info, config, state)
	if err != nil {
		common.LogError(err.Error())
		return
	}

	//
	if len(targetInfos) > 0 {
		ExecuteScanTasks(config, state, targetInfos, s, ch, wg)
	}
}

// PrepareTargets
func (s *ServiceScanStrategy) PrepareTargets(info common.HostInfo, config *common.Config, state *common.State) []common.HostInfo {
	//
	targetInfos, err := s.discoverTargets(info.Host, info, config, state)
	if err != nil {
		common.LogError(err.Error())
		return nil
	}
	return targetInfos
}

// LogVulnerabilityPluginInfo
func (s *ServiceScanStrategy) LogVulnerabilityPluginInfo(targets []common.HostInfo, config *common.Config) {
	allPlugins, isCustomMode := s.GetPlugins(config)

	//
	servicePluginSet := make(map[string]struct{}, len(allPlugins))

	for _, pluginName := range allPlugins {
		//
		if !s.pluginExists(pluginName) {
			continue
		}

		//
		if !s.isPluginPassesFilterType(pluginName, isCustomMode, config) {
			continue
		}

		//
		for _, target := range targets {
			if target.Port == 0 {
				continue
			}

			//  host:port Webhost
			if s.isPluginApplicableToPortWithHost(pluginName, target.Host, target.Port) {
				servicePluginSet[pluginName] = struct{}{}
				break //
			}
		}
	}

	//
	var servicePlugins []string
	for pluginName := range servicePluginSet {
		servicePlugins = append(servicePlugins, pluginName)
	}

	//
	if len(servicePlugins) > 0 {
		common.LogInfo(i18n.Tr("service_plugin_info", strings.Join(servicePlugins, ", ")))
	} else {
		common.LogInfo(i18n.GetText("scan_no_service_plugins"))
	}
}

// =============================================================================
//  PortDiscoveryService
// =============================================================================

// discoverTargets
func (s *ServiceScanStrategy) discoverTargets(hostInput string, baseInfo common.HostInfo, config *common.Config, state *common.State) ([]common.HostInfo, error) {
	//
	fv := common.GetFlagVars()
	hosts, err := parsers.ParseIP(hostInput, fv.HostsFile, fv.ExcludeHosts)
	if err != nil {
		return nil, fmt.Errorf("%s: %w", i18n.GetText("parse_target_failed"), err)
	}

	var targetInfos []common.HostInfo

	//
	if len(hosts) > 0 || len(state.GetHostPorts()) > 0 {
		//
		if s.shouldPerformLivenessCheck(hosts, config) {
			hosts = CheckLive(hosts, false, config, state)
			common.LogInfo(i18n.Tr("alive_hosts_count_info", len(hosts)))
		}

		//
		alivePorts := s.discoverAlivePorts(hosts, config, state)
		if len(alivePorts) > 0 {
			targetInfos = s.convertToTargetInfos(alivePorts, baseInfo)
		}
	}

	return targetInfos, nil
}

// shouldPerformLivenessCheck
func (s *ServiceScanStrategy) shouldPerformLivenessCheck(hosts []string, config *common.Config) bool {
	return !config.DisablePing && len(hosts) > 1
}

// discoverAlivePorts
func (s *ServiceScanStrategy) discoverAlivePorts(hosts []string, config *common.Config, state *common.State) []string {
	var alivePorts []string

	// host:portSmartIdentify
	hostPorts := state.GetHostPorts()
	if len(hostPorts) > 0 {
		alivePorts = hostPorts
		common.LogInfo(i18n.Tr("alive_ports_count", len(alivePorts)))
		state.ClearHostPorts()
		return alivePorts
	}

	//
	if len(hosts) > 0 {
		alivePorts = EnhancedPortScan(hosts, config.Target.Ports, int64(config.Timeout.Seconds()), config, state)
	}

	return alivePorts
}

// convertToTargetInfos
func (s *ServiceScanStrategy) convertToTargetInfos(ports []string, baseInfo common.HostInfo) []common.HostInfo {
	var infos []common.HostInfo

	for _, targetIP := range ports {
		hostParts := strings.Split(targetIP, ":")
		if len(hostParts) != 2 {
			common.LogError(i18n.Tr("invalid_target_format", targetIP))
			continue
		}

		//
		host := strings.TrimSpace(hostParts[0])
		portStr := strings.TrimSpace(hostParts[1])
		if host == "" || portStr == "" {
			common.LogError(i18n.Tr("invalid_target_format", targetIP))
			continue
		}

		// scanner.goparsePort
		port, err := strconv.Atoi(portStr)
		if err != nil {
			common.LogError(i18n.Tr("host_port_invalid", host, portStr))
			continue
		}
		if port < 1 || port > 65535 {
			common.LogError(i18n.Tr("host_port_out_of_range", host, port))
			continue
		}

		info := baseInfo
		info.Host = host
		info.Port = port
		// Infotargetslice
		if len(baseInfo.Info) > 0 {
			info.Info = append([]string(nil), baseInfo.Info...)
		}
		infos = append(infos, info)
	}

	return infos
}
