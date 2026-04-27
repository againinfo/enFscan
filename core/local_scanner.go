package core

import (
	"sync"

	"github.com/shadow1ng/fscan/common"
	"github.com/shadow1ng/fscan/common/i18n"
	"github.com/shadow1ng/fscan/plugins"
)

// LocalScanStrategy
type LocalScanStrategy struct {
	*BaseScanStrategy
}

// NewLocalScanStrategy
func NewLocalScanStrategy() *LocalScanStrategy {
	return &LocalScanStrategy{
		BaseScanStrategy: NewBaseScanStrategy("Local Scan", FilterLocal),
	}
}

// LogPluginInfo -local
func (s *LocalScanStrategy) LogPluginInfo(config *common.Config) {
	localPlugin := config.LocalPlugin
	if localPlugin != "" {
		common.LogInfo(i18n.Tr("local_plugin_info", localPlugin))
	} else {
		common.LogError(i18n.GetText("local_plugin_not_specified"))
	}
}

// Name
func (s *LocalScanStrategy) Name() string {
	return i18n.GetText("scan_strategy_local_name")
}

// Description
func (s *LocalScanStrategy) Description() string {
	return i18n.GetText("scan_strategy_local_desc")
}

// Execute
func (s *LocalScanStrategy) Execute(config *common.Config, state *common.State, info common.HostInfo, ch chan struct{}, wg *sync.WaitGroup) {
	//
	s.LogScanStart()

	//
	if err := s.ValidateConfiguration(); err != nil {
		common.LogError(err.Error())
		return
	}

	//
	if config.LocalPlugin != "" {
		if !plugins.Exists(config.LocalPlugin) {
			common.LogError(i18n.Tr("local_plugin_not_found", config.LocalPlugin))
			return
		}
	}

	//
	s.LogPluginInfo(config)

	//
	targets := s.PrepareTargets(info)

	//
	ExecuteScanTasks(config, state, targets, s, ch, wg)
}

// PrepareTargets
func (s *LocalScanStrategy) PrepareTargets(info common.HostInfo) []common.HostInfo {
	//
	return []common.HostInfo{info}
}
