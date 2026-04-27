//go:build plugin_rdp || !plugin_selective

package services

import (
	"context"
	"fmt"
	"strings"

	"github.com/shadow1ng/fscan/common"
	"github.com/shadow1ng/fscan/common/i18n"
	"github.com/shadow1ng/fscan/mylib/grdp/glog"
	"github.com/shadow1ng/fscan/mylib/grdp/login"
	"github.com/shadow1ng/fscan/mylib/grdp/protocol/x224"
	"github.com/shadow1ng/fscan/plugins"
)

// RDPPlugin RDP - RDP
type RDPPlugin struct {
	plugins.BasePlugin
}

// NewRDPPlugin RDP
func NewRDPPlugin() *RDPPlugin {
	return &RDPPlugin{
		BasePlugin: plugins.NewBasePlugin("rdp"),
	}
}

// Scan RDP -  +
func (p *RDPPlugin) Scan(ctx context.Context, info *common.HostInfo, config *common.Config, state *common.State) *ScanResult {
	target := info.Target()

	// grdp
	login.LogLever = glog.NONE //

	//
	if config.Network.Socks5Proxy != "" {
		login.Socks5Proxy = config.Network.Socks5Proxy
	}

	//
	credentials := GenerateCredentials("rdp", config)

	// 1
	isSingleCredentialTest := len(credentials) == 1

	var osInfo map[string]any

	// ============================================
	//
	//
	// ============================================
	if !isSingleCredentialTest {
		osInfo = p.probeOSInfo(target, config, state)
		if len(osInfo) > 0 {
			p.logOSInfo(target, osInfo)
		}
	}

	// ============================================
	//
	// ============================================
	if config.DisableBrute {
		//
		if osInfo == nil {
			osInfo = p.probeOSInfo(target, config, state)
			if len(osInfo) > 0 {
				p.logOSInfo(target, osInfo)
			}
		}
		banner := p.buildBanner(osInfo)
		common.LogSuccess(i18n.Tr("rdp_service", target, banner))
		return &ScanResult{
			Success: true,
			Type:    plugins.ResultTypeService,
			Service: "rdp",
			Banner:  banner,
		}
	}
	if len(credentials) == 0 {
		credentials = []Credential{
			{Username: "administrator", Password: ""},
			{Username: "administrator", Password: "administrator"},
			{Username: "administrator", Password: "password"},
			{Username: "administrator", Password: "123456"},
			{Username: "admin", Password: "admin"},
			{Username: "admin", Password: "123456"},
			{Username: "user", Password: "user"},
			{Username: "test", Password: "test"},
		}
	}

	//
	domain := config.Credentials.Domain
	if domain == "" {
		// OSInfo
		if osInfo != nil {
			if val, ok := osInfo["NetBIOSDomainName"].(string); ok && val != "" {
				domain = val
			}
		}
	}

	//
	for _, cred := range credentials {
		// Context
		select {
		case <-ctx.Done():
			return &ScanResult{
				Success: false,
				Service: "rdp",
				Error:   ctx.Err(),
			}
		default:
		}

		// RDP
		success, err := p.rdpCrack(target, domain, cred.Username, cred.Password, config, state)
		if success {
			displayDomain := domain
			if displayDomain == "" {
				displayDomain = "WORKGROUP"
			}

			result := fmt.Sprintf("RDP %s %s\\%s %s", target, displayDomain, cred.Username, cred.Password)
			common.LogVuln(result)

			return &ScanResult{
				Success:  true,
				Type:     plugins.ResultTypeCredential,
				Service:  "rdp",
				Username: cred.Username,
				Password: cred.Password,
				Banner:   p.buildBanner(osInfo),
			}
		}

		//
		if err != nil && strings.Contains(err.Error(), "dial err") {
			//
			return &ScanResult{
				Success: false,
				Service: "rdp",
				Error:   fmt.Errorf("RDP"),
			}
		}
	}

	//
	return &ScanResult{
		Success: false,
		Service: "rdp",
		Error:   fmt.Errorf("RDP"),
	}
}

// rdpCrack NLA
func (p *RDPPlugin) rdpCrack(host, domain, user, password string, config *common.Config, state *common.State) (bool, error) {
	timeout := int64(config.Timeout.Seconds())

	// NLARDP
	//
	success, err := login.NlaAuth(host, domain, user, password, timeout)
	if success {
		state.IncrementTCPSuccessPacketCount()
		return true, nil
	}

	if err != nil && strings.Contains(err.Error(), "dial err") {
		state.IncrementTCPFailedPacketCount()
		return false, err
	}

	state.IncrementTCPFailedPacketCount()
	return false, err
}

// probeOSInfo NLA
func (p *RDPPlugin) probeOSInfo(host string, config *common.Config, state *common.State) map[string]any {
	timeout := int64(config.Timeout.Seconds())
	client := login.NewClient(host, glog.NONE)

	//  PROTOCOL_HYBRID
	// NLA
	osInfo := client.ProbeOSInfo(host, "", "", "", timeout, x224.PROTOCOL_HYBRID)

	if len(osInfo) > 0 {
		state.IncrementTCPSuccessPacketCount()
	} else {
		state.IncrementTCPFailedPacketCount()
	}

	return osInfo
}

// logOSInfo
func (p *RDPPlugin) logOSInfo(target string, osInfo map[string]any) {
	var parts []string

	//
	hostname := p.extractStringField(osInfo, "NetBIOSComputerName")
	dnsDomain := p.extractStringField(osInfo, "DNSDomainName")
	fqdn := p.extractStringField(osInfo, "FQDN")
	netbiosDomain := p.extractStringField(osInfo, "NetBIOSDomainName")
	productVersion := p.extractStringField(osInfo, "ProductVersion")
	osVersion := p.extractStringField(osInfo, "OsVerion")

	//
	if hostname == "" && dnsDomain == "" && fqdn == "" && netbiosDomain == "" && productVersion == "" && osVersion == "" {
		return
	}

	//
	if osVersion != "" {
		parts = append(parts, fmt.Sprintf("OS:%s", osVersion))
	}
	if productVersion != "" {
		parts = append(parts, fmt.Sprintf("Build:Windows %s", productVersion))
	}
	if hostname != "" {
		parts = append(parts, fmt.Sprintf("Hostname:%s", hostname))
	}
	if dnsDomain != "" {
		parts = append(parts, fmt.Sprintf("DNSDomain:%s", dnsDomain))
	}
	if fqdn != "" {
		parts = append(parts, fmt.Sprintf("FQDN:%s", fqdn))
	}
	if netbiosDomain != "" {
		parts = append(parts, fmt.Sprintf("NetBIOSDomain:%s", netbiosDomain))
	}

	if len(parts) > 0 {
		info := fmt.Sprintf("RDP %s [%s]", target, strings.Join(parts, ", "))
		common.LogSuccess(info)
	}
}

// buildBanner Banner
func (p *RDPPlugin) buildBanner(osInfo map[string]any) string {
	if len(osInfo) == 0 {
		return "RDP"
	}

	osVersion := p.extractStringField(osInfo, "OsVerion")
	hostname := p.extractStringField(osInfo, "NetBIOSComputerName")

	if osVersion != "" && hostname != "" {
		return fmt.Sprintf("RDP (%s, %s)", osVersion, hostname)
	} else if osVersion != "" {
		return fmt.Sprintf("RDP (%s)", osVersion)
	} else if hostname != "" {
		return fmt.Sprintf("RDP (Hostname:%s)", hostname)
	}

	return "RDP"
}

// extractStringField
func (p *RDPPlugin) extractStringField(osInfo map[string]any, key string) string {
	if value, exists := osInfo[key]; exists {
		if strValue, ok := value.(string); ok {
			return strValue
		}
	}
	return ""
}

// init
func init() {
	//
	RegisterPluginWithPorts("rdp", func() Plugin {
		return NewRDPPlugin()
	}, []int{3389})
}
