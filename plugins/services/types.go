package services

import (
	"context"

	"github.com/shadow1ng/fscan/common"
	"github.com/shadow1ng/fscan/plugins"
)

// -
type Plugin interface {
	Name() string
	Scan(ctx context.Context, info *common.HostInfo, config *common.Config, state *common.State) *ScanResult
}

type ScanResult = plugins.Result
type ExploitResult = plugins.ExploitResult
type Exploiter = plugins.Exploiter
type Credential = plugins.Credential

// RegisterPluginWithPorts
func RegisterPluginWithPorts(name string, factory func() Plugin, ports []int) {
	plugins.RegisterWithPorts(name, func() plugins.Plugin {
		return factory()
	}, ports)
}

var GenerateCredentials = plugins.GenerateCredentials
