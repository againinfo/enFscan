//go:build plugin_webpoc || !plugin_selective

package web

import (
	"context"
	"fmt"
	"strings"

	"github.com/shadow1ng/fscan/common"
	"github.com/shadow1ng/fscan/plugins"
	WebScan "github.com/shadow1ng/fscan/webscan"
)

// CDN/WAF
// : wafw00f (https://github.com/EnableSecurity/wafw00f)
var cdnWafFingerprints = []string{
	// CDN
	"CloudFlare", "Cloudfront", "Fastly", "Akamai", "KONA",
	"Incapsula", "Imperva", "Sucuri", "StackPath", "KeyCDN",
	"MaxCDN", "Edgecast", "Limelight", "CacheFly", "Azion",

	// WAF
	"AWSWAF", "AWS-WAF", "AWS ELB", "Azure", "AzureFrontDoor",
	"GoogleCloud", "GCP", "Armor",

	// /WAF
	"F5-BigIP", "F5BigIP", "Barracuda", "Fortinet", "FortiWeb", "FortiGate",
	"Palo Alto", "PaloAlto", "Citrix", "NetScaler", "Radware", "AppWall",
	"Imperva SecureSphere", "ModSecurity", "NAXSI",

	// CDN
	"CDN", "", "AliYunDun", "AliCDN",
	"", "QCloud", "CDN",
	"", "Baidu", "CDN",
	"", "HuaweiCloud",
	"", "Qiniu",
	"", "ChinaNetCenter", "ChinaCache",
	"", "ChinaCache",
	"", "Upyun",
	"", "BaishanCloud",

	// WAF
	"360", "360WAF", "",
	"", "NSFOCUS", "",
	"Topsec-Waf", "",
	"Safe3", "Safe3WAF",
	"Safedog", "",
	"", "Knownsec", "",
	"", "Jiasule",
	"", "Yunsuo",
	"", "Yundun",
	"", "XuanwuDun",
	"", "Chaitin", "SafeLine",
	"", "DBAppSecurity",
	"", "Sangfor",
	"", "Venustech",
	"", "Hillstone",
	"", "WebRAY",

	//
	"WAF", "CDN", "Proxy", "Cache", "DDoS-Guard", "AntiDDoS",
}

// cdnWafFingerprintsLower
var cdnWafFingerprintsLower []string

func init() {
	cdnWafFingerprintsLower = make([]string, len(cdnWafFingerprints))
	for i, fp := range cdnWafFingerprints {
		cdnWafFingerprintsLower[i] = strings.ToLower(fp)
	}
}

// WebPocPlugin Web
type WebPocPlugin struct {
	plugins.BasePlugin
}

// NewWebPocPlugin Web POC
func NewWebPocPlugin() *WebPocPlugin {
	return &WebPocPlugin{
		BasePlugin: plugins.NewBasePlugin("webpoc"),
	}
}

// Scan Web POC
// POCwebtitle
// (-full)POC
func (p *WebPocPlugin) Scan(ctx context.Context, info *common.HostInfo, config *common.Config, state *common.State) *WebScanResult {
	if config.POC.Disabled {
		return &WebScanResult{
			Success: false,
			Error:   fmt.Errorf("POC"),
		}
	}

	// POCwebtitle
	if !config.POC.Full {
		return &WebScanResult{
			Success: true,
			Skipped: true,
		}
	}

	// CDN/WAFPOC
	target := info.Target()
	common.LogDebug(fmt.Sprintf("WebPOC %s ", target))
	WebScan.WebScan(info, config)

	return &WebScanResult{
		Type:    plugins.ResultTypeWeb,
		Success: true,
	}
}

// matchCDNorWAF CDN/WAF
func matchCDNorWAF(fingerprints []string) string {
	for _, fp := range fingerprints {
		fpLower := strings.ToLower(fp)
		for i, cdnLower := range cdnWafFingerprintsLower {
			if strings.Contains(fpLower, cdnLower) {
				return cdnWafFingerprints[i] //
			}
		}
	}
	return ""
}

// init
func init() {
	RegisterWebPlugin("webpoc", func() WebPlugin {
		return NewWebPocPlugin()
	})
}
