//go:build (plugin_systeminfo || !plugin_selective) && !no_local

package local

import (
	"context"
	"fmt"
	"os"
	"os/exec"
	"os/user"
	"runtime"
	"strings"

	"github.com/shadow1ng/fscan/common"
	"github.com/shadow1ng/fscan/common/i18n"
	"github.com/shadow1ng/fscan/plugins"
)

// SystemInfoPlugin
//
// -
// -
// -
type SystemInfoPlugin struct {
	plugins.BasePlugin
}

// NewSystemInfoPlugin
func NewSystemInfoPlugin() *SystemInfoPlugin {
	return &SystemInfoPlugin{
		BasePlugin: plugins.NewBasePlugin("systeminfo"),
	}
}

// Scan  -
func (p *SystemInfoPlugin) Scan(ctx context.Context, info *common.HostInfo, config *common.Config, state *common.State) *plugins.Result {
	var output strings.Builder

	output.WriteString("===  ===\n")
	common.LogSuccess(i18n.GetText("systeminfo_start"))

	//
	output.WriteString(fmt.Sprintf(": %s\n", runtime.GOOS))
	output.WriteString(fmt.Sprintf(": %s\n", runtime.GOARCH))
	output.WriteString(fmt.Sprintf("CPU: %d\n", runtime.NumCPU()))

	common.LogInfo(i18n.Tr("systeminfo_os", runtime.GOOS))
	common.LogInfo(i18n.Tr("systeminfo_arch", runtime.GOARCH))
	common.LogInfo(i18n.Tr("systeminfo_cpu", runtime.NumCPU()))

	//
	if hostname, err := os.Hostname(); err == nil {
		output.WriteString(fmt.Sprintf(": %s\n", hostname))
		common.LogInfo(i18n.Tr("systeminfo_hostname", hostname))
	}

	//
	if currentUser, err := user.Current(); err == nil {
		output.WriteString(fmt.Sprintf(": %s\n", currentUser.Username))
		common.LogInfo(i18n.Tr("systeminfo_user", currentUser.Username))
		if currentUser.HomeDir != "" {
			output.WriteString(fmt.Sprintf(": %s\n", currentUser.HomeDir))
			common.LogInfo(i18n.Tr("systeminfo_homedir", currentUser.HomeDir))
		}
	}

	//
	if workDir, err := os.Getwd(); err == nil {
		output.WriteString(fmt.Sprintf(": %s\n", workDir))
		common.LogInfo(i18n.Tr("systeminfo_workdir", workDir))
	}

	//
	output.WriteString(fmt.Sprintf(": %s\n", os.TempDir()))
	common.LogInfo(i18n.Tr("systeminfo_tempdir", os.TempDir()))

	//
	if path := os.Getenv("PATH"); path != "" {
		pathCount := len(strings.Split(path, string(os.PathListSeparator)))
		output.WriteString(fmt.Sprintf("PATH: %d\n", pathCount))
		common.LogInfo(i18n.Tr("systeminfo_pathcount", pathCount))
	}

	//
	platformInfo := p.getPlatformSpecificInfo()
	if platformInfo != "" {
		output.WriteString("\n===  ===\n")
		output.WriteString(platformInfo)
		//
		p.logPlatformInfo()
	}

	return &plugins.Result{
		Success: true,
		Type:    plugins.ResultTypeService,
		Output:  output.String(),
		Error:   nil,
	}
}

// getPlatformSpecificInfo  -
func (p *SystemInfoPlugin) getPlatformSpecificInfo() string {
	var info strings.Builder

	switch runtime.GOOS {
	case "windows":
		// Windows
		if output, err := p.runCommand("cmd", "/c", "ver"); err == nil {
			info.WriteString(i18n.Tr("systeminfo_winver", strings.TrimSpace(output)) + "\n")
		}

		//
		if output, err := p.runCommand("cmd", "/c", "echo %USERDOMAIN%"); err == nil {
			domain := strings.TrimSpace(output)
			if domain != "" && domain != "%USERDOMAIN%" {
				info.WriteString(i18n.Tr("systeminfo_domain", domain) + "\n")
			}
		}

	case "linux", "darwin":
		// Unix
		if output, err := p.runCommand("uname", "-a"); err == nil {
			info.WriteString(i18n.Tr("systeminfo_kernel", strings.TrimSpace(output)) + "\n")
		}

		// Linux
		if runtime.GOOS == "linux" {
			if output, err := p.runCommand("lsb_release", "-d"); err == nil {
				info.WriteString(i18n.Tr("systeminfo_distro", strings.TrimSpace(output)) + "\n")
			} else if p.fileExists("/etc/os-release") {
				info.WriteString(i18n.GetText("systeminfo_distro_exists") + "\n")
			}
		}

		// whoami
		if output, err := p.runCommand("whoami"); err == nil {
			info.WriteString(i18n.Tr("systeminfo_whoami", strings.TrimSpace(output)) + "\n")
		}
	}

	return info.String()
}

// runCommand  -
func (p *SystemInfoPlugin) runCommand(name string, args ...string) (string, error) {
	cmd := exec.Command(name, args...)
	output, err := cmd.Output()
	return string(output), err
}

// fileExists
func (p *SystemInfoPlugin) fileExists(path string) bool {
	_, err := os.Stat(path)
	return err == nil
}

// logPlatformInfo
func (p *SystemInfoPlugin) logPlatformInfo() {
	switch runtime.GOOS {
	case "windows":
		// Windows
		if output, err := p.runCommand("cmd", "/c", "ver"); err == nil {
			common.LogInfo(i18n.Tr("systeminfo_winver", strings.TrimSpace(output)))
		}

		//
		if output, err := p.runCommand("cmd", "/c", "echo %USERDOMAIN%"); err == nil {
			domain := strings.TrimSpace(output)
			if domain != "" && domain != "%USERDOMAIN%" {
				common.LogInfo(i18n.Tr("systeminfo_domain", domain))
			}
		}

	case "linux", "darwin":
		// Unix
		if output, err := p.runCommand("uname", "-a"); err == nil {
			common.LogInfo(i18n.Tr("systeminfo_kernel", strings.TrimSpace(output)))
		}

		// Linux
		if runtime.GOOS == "linux" {
			if output, err := p.runCommand("lsb_release", "-d"); err == nil {
				common.LogInfo(i18n.Tr("systeminfo_distro", strings.TrimSpace(output)))
			} else if p.fileExists("/etc/os-release") {
				common.LogInfo(i18n.GetText("systeminfo_distro_exists"))
			}
		}

		// whoami
		if output, err := p.runCommand("whoami"); err == nil {
			common.LogInfo(i18n.Tr("systeminfo_whoami", strings.TrimSpace(output)))
		}
	}
}

func init() {
	RegisterLocalPlugin("systeminfo", func() Plugin {
		return NewSystemInfoPlugin()
	})
}
