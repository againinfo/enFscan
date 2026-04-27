//go:build plugin_smb || !plugin_selective

package services

import (
	"context"
	"fmt"
	"strings"

	"github.com/shadow1ng/fscan/common"
	"github.com/shadow1ng/fscan/common/i18n"
	"github.com/shadow1ng/fscan/plugins"
)

// SmbPlugin SMB
//
//	smb, smb2, smbinfo, smbghost
type SmbPlugin struct {
	plugins.BasePlugin
}

func NewSmbPlugin() *SmbPlugin {
	return &SmbPlugin{
		BasePlugin: plugins.NewBasePlugin("smb"),
	}
}

func (p *SmbPlugin) Scan(ctx context.Context, info *common.HostInfo, config *common.Config, state *common.State) *plugins.Result {
	target := info.Target()

	//
	if info.Port != 445 && info.Port != 139 {
		return &ScanResult{
			Success: false,
			Service: "smb",
			Error:   fmt.Errorf("SMB139445"),
		}
	}

	// 1.
	smbTarget, err := probeTarget(info.Host, info.Port, config.Timeout)
	if err != nil {
		state.IncrementTCPFailedPacketCount()
		return &ScanResult{
			Success: false,
			Service: "smb",
			Error:   fmt.Errorf("SMB: %w", err),
		}
	}
	state.IncrementTCPSuccessPacketCount()

	//
	p.logSMBInfo(target, smbTarget)

	// 2.  (SMBv2+445)
	if smbTarget.Protocol == SMBProtocol2 && info.Port == 445 {
		if checkSMBGhost(info.Host, config.Timeout) {
			smbTarget.Vulnerable = &SMBVuln{CVE20200796: true}
			common.LogVuln(i18n.Tr("smbghost_vuln", target))
		}
	}

	//
	if config.DisableBrute {
		return p.buildInfoResult(smbTarget)
	}

	// 3.
	auth := p.getAuthenticator(smbTarget.Protocol)

	// 4.
	if result := p.testUnauthorizedAccess(ctx, info, auth, config, state); result != nil && result.Success {
		var successMsg string
		if config.Credentials.Domain != "" {
			successMsg = fmt.Sprintf("SMB %s  - %s\\%s:%s", target, config.Credentials.Domain, result.Username, result.Password)
		} else {
			successMsg = fmt.Sprintf("SMB %s  - %s:%s", target, result.Username, result.Password)
		}
		common.LogVuln(successMsg)
		return result
	}

	// 5.
	credentials := plugins.GenerateCredentials("smb", config)
	if len(credentials) == 0 {
		return p.buildInfoResult(smbTarget)
	}

	creds := make([]Credential, len(credentials))
	for i, c := range credentials {
		creds[i] = Credential{Username: c.Username, Password: c.Password}
	}

	authFn := p.createAuthFunc(info, auth, config, state)
	testConfig := DefaultConcurrentTestConfig(config)

	result := TestCredentialsConcurrently(ctx, creds, authFn, "smb", testConfig)

	if result.Success {
		var successMsg string
		if config.Credentials.Domain != "" {
			successMsg = fmt.Sprintf("SMB %s %s\\%s:%s", target, config.Credentials.Domain, result.Username, result.Password)
		} else {
			successMsg = fmt.Sprintf("SMB %s %s:%s", target, result.Username, result.Password)
		}
		common.LogVuln(successMsg)
	}

	return result
}

// getAuthenticator
func (p *SmbPlugin) getAuthenticator(protocol SMBProtocol) SMBAuthenticator {
	if protocol == SMBProtocol1 {
		return &SMB1Authenticator{}
	}
	return &SMB2Authenticator{}
}

// createAuthFunc
func (p *SmbPlugin) createAuthFunc(info *common.HostInfo, auth SMBAuthenticator, config *common.Config, state *common.State) AuthFunc {
	return func(ctx context.Context, cred Credential) *AuthResult {
		result, _ := auth.Authenticate(ctx, info.Host, info.Port, cred, config.Credentials.Domain, config.Timeout)
		if result.Success {
			state.IncrementTCPSuccessPacketCount()
		} else {
			state.IncrementTCPFailedPacketCount()
		}
		return result
	}
}

// testUnauthorizedAccess
func (p *SmbPlugin) testUnauthorizedAccess(ctx context.Context, info *common.HostInfo, auth SMBAuthenticator, config *common.Config, state *common.State) *ScanResult {
	target := info.Target()

	unauthorizedCreds := []Credential{
		{Username: "", Password: ""},
		{Username: "guest", Password: ""},
		{Username: "anonymous", Password: ""},
	}

	for _, cred := range unauthorizedCreds {
		shareInfo, err := auth.ListShares(ctx, info.Host, info.Port, cred, config.Credentials.Domain, config.Timeout)
		if err == nil && len(shareInfo) > 0 {
			var output strings.Builder
			displayUser := cred.Username
			if displayUser == "" {
				displayUser = "<empty>"
			}
			output.WriteString(fmt.Sprintf("SMB %s  - %s:%s", target, displayUser, cred.Password))
			for _, share := range shareInfo {
				output.WriteString(fmt.Sprintf("\n%s", share))
			}

			common.LogSuccess(output.String())

			return &ScanResult{
				Success:  true,
				Type:     plugins.ResultTypeCredential,
				Service:  "smb",
				Username: cred.Username,
				Password: cred.Password,
				Banner:   "SMB",
			}
		}
	}

	return nil
}

// logSMBInfo SMB
func (p *SmbPlugin) logSMBInfo(target string, info *SMBTarget) {
	msg := fmt.Sprintf("SMBInfo %s", target)
	if info.OSVersion != "" {
		msg += fmt.Sprintf(" [%s]", info.OSVersion)
	}
	if info.ComputerName != "" {
		msg += fmt.Sprintf(" %s", info.ComputerName)
	}
	msg += fmt.Sprintf(" %s", info.Protocol.String())
	common.LogSuccess(msg)
}

// buildInfoResult
func (p *SmbPlugin) buildInfoResult(info *SMBTarget) *ScanResult {
	result := &ScanResult{
		Success: true,
		Type:    plugins.ResultTypeService,
		Service: "smb",
		Banner:  info.Summary(),
	}

	//
	if info.Vulnerable != nil && info.Vulnerable.CVE20200796 {
		result.Type = plugins.ResultTypeVuln
		result.Banner = fmt.Sprintf("%s CVE-2020-0796", info.Summary())
	}

	return result
}

func init() {
	RegisterPluginWithPorts("smb", func() Plugin {
		return NewSmbPlugin()
	}, []int{139, 445})
}
