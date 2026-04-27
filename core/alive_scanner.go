package core

import (
	"fmt"
	"sync"
	"time"

	"github.com/shadow1ng/fscan/common"
	"github.com/shadow1ng/fscan/common/i18n"
	"github.com/shadow1ng/fscan/common/parsers"
)

/*
AliveScanner.go -

ICMP/Ping

*/

// AliveScanStrategy
type AliveScanStrategy struct {
	*BaseScanStrategy
	startTime time.Time
	stats     AliveStats
}

// AliveStats
type AliveStats struct {
	TotalHosts    int           //
	AliveHosts    int           //
	DeadHosts     int           //
	ScanDuration  time.Duration //
	SuccessRate   float64       //
	AliveHostList []string      //
}

// NewAliveScanStrategy
func NewAliveScanStrategy() *AliveScanStrategy {
	return &AliveScanStrategy{
		BaseScanStrategy: NewBaseScanStrategy("", FilterNone),
		startTime:        time.Now(),
	}
}

// Name
func (s *AliveScanStrategy) Name() string {
	return i18n.GetText("scan_strategy_alive_name")
}

// Description
func (s *AliveScanStrategy) Description() string {
	return i18n.GetText("scan_strategy_alive_desc")
}

// Execute
func (s *AliveScanStrategy) Execute(config *common.Config, state *common.State, info common.HostInfo, ch chan struct{}, wg *sync.WaitGroup) {
	//  -h  -hf
	fv := common.GetFlagVars()
	if info.Host == "" && fv.HostsFile == "" {
		common.LogError(i18n.GetText("parse_error_target_empty"))
		return
	}

	//
	s.performAliveScan(info, config, state)

	//
	s.outputStats()
}

// performAliveScan
func (s *AliveScanStrategy) performAliveScan(info common.HostInfo, config *common.Config, state *common.State) {
	//
	fv := common.GetFlagVars()
	hosts, err := parsers.ParseIP(info.Host, fv.HostsFile, fv.ExcludeHosts)
	if err != nil {
		common.LogError(i18n.Tr("parse_target_failed", err))
		return
	}

	if len(hosts) == 0 {
		common.LogError(i18n.GetText("parse_error_no_hosts"))
		return
	}

	//
	s.stats.TotalHosts = len(hosts)
	s.stats.AliveHosts = 0
	s.stats.DeadHosts = 0

	//
	aliveList := CheckLive(hosts, false, config, state) // ICMP

	//
	s.stats.AliveHosts = len(aliveList)
	s.stats.DeadHosts = s.stats.TotalHosts - s.stats.AliveHosts
	s.stats.ScanDuration = time.Since(s.startTime)
	s.stats.AliveHostList = aliveList //

	if s.stats.TotalHosts > 0 {
		s.stats.SuccessRate = float64(s.stats.AliveHosts) / float64(s.stats.TotalHosts) * 100
	}
}

// outputStats
func (s *AliveScanStrategy) outputStats() {
	//
	for _, host := range s.stats.AliveHostList {
		common.LogSuccess(fmt.Sprintf("alive %s", host))
	}
}

// PrepareTargets
func (s *AliveScanStrategy) PrepareTargets(info common.HostInfo) []common.HostInfo {
	//
	return nil
}

// GetPlugins
func (s *AliveScanStrategy) GetPlugins(config *common.Config) ([]string, bool) {
	return []string{}, false
}
