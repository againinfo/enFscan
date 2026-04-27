package web

import (
	"context"

	"github.com/shadow1ng/fscan/common"
	"github.com/shadow1ng/fscan/plugins"
)

// WebPlugin Web - HTTP
type WebPlugin interface {
	Name() string
	Scan(ctx context.Context, info *common.HostInfo, config *common.Config, state *common.State) *WebScanResult
}

// WebScanResult Web
type WebScanResult = plugins.Result

// RegisterWebPlugin Web - web
func RegisterWebPlugin(name string, creator func() WebPlugin) {
	plugins.RegisterWithTypes(name, func() plugins.Plugin {
		return creator()
	}, []int{}, []string{plugins.PluginTypeWeb})
}
