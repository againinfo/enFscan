package local

import (
	"context"

	"github.com/shadow1ng/fscan/common"
	"github.com/shadow1ng/fscan/plugins"
)

// Plugin  -
type Plugin interface {
	Name() string
	Scan(ctx context.Context, info *common.HostInfo, config *common.Config, state *common.State) *plugins.Result
}

// RegisterLocalPlugin  - local
func RegisterLocalPlugin(name string, creator func() Plugin) {
	plugins.RegisterWithTypes(name, func() plugins.Plugin {
		return creator()
	}, []int{}, []string{plugins.PluginTypeLocal})
}
