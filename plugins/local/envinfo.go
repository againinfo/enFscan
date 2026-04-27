//go:build (plugin_envinfo || !plugin_selective) && !no_local

package local

import (
	"context"
	"fmt"
	"os"
	"strings"

	"github.com/shadow1ng/fscan/common"
	"github.com/shadow1ng/fscan/common/i18n"
	"github.com/shadow1ng/fscan/plugins"
)

// EnvInfoPlugin
// ""
// -
// -
// -
type EnvInfoPlugin struct {
	plugins.BasePlugin
}

// NewEnvInfoPlugin
func NewEnvInfoPlugin() *EnvInfoPlugin {
	return &EnvInfoPlugin{
		BasePlugin: plugins.NewBasePlugin("envinfo"),
	}
}

// Scan  -
func (p *EnvInfoPlugin) Scan(ctx context.Context, info *common.HostInfo, config *common.Config, state *common.State) *plugins.Result {
	var output strings.Builder
	var sensitiveVars []string

	output.WriteString("===  ===\n")

	//
	envs := os.Environ()
	output.WriteString(fmt.Sprintf(": %d\n\n", len(envs)))

	//  -
	sensitiveKeywords := []string{
		"password", "passwd", "pwd", "secret", "key", "token",
		"auth", "credential", "api", "access", "session",
		"", "", "", "",
	}

	//  -
	importantVars := []string{
		"PATH", "HOME", "USER", "USERNAME", "USERPROFILE", "TEMP", "TMP",
		"HOMEPATH", "COMPUTERNAME", "USERDOMAIN", "PROCESSOR_ARCHITECTURE",
	}

	output.WriteString("===  ===\n")
	for _, envVar := range importantVars {
		if value := os.Getenv(envVar); value != "" {
			// PATH -
			if envVar == "PATH" {
				paths := strings.Split(value, string(os.PathListSeparator))
				output.WriteString(fmt.Sprintf("%s: %d\n", envVar, len(paths)))
			} else {
				output.WriteString(fmt.Sprintf("%s: %s\n", envVar, value))
			}
		}
	}

	//
	output.WriteString("\n===  ===\n")
	for _, env := range envs {
		parts := strings.SplitN(env, "=", 2)
		if len(parts) != 2 {
			continue
		}

		envName := strings.ToLower(parts[0])
		envValue := parts[1]

		//
		for _, keyword := range sensitiveKeywords {
			if strings.Contains(envName, keyword) {
				//
				displayValue := envValue
				if len(envValue) > 10 {
					displayValue = envValue[:10] + "..."
				}

				sensitiveInfo := fmt.Sprintf("%s: %s", parts[0], displayValue)
				sensitiveVars = append(sensitiveVars, sensitiveInfo)
				output.WriteString(sensitiveInfo + "\n")
				common.LogSuccess(i18n.Tr("envinfo_sensitive", parts[0]))
				break
			}
		}
	}

	if len(sensitiveVars) == 0 {
		output.WriteString("\n")
	}

	//
	output.WriteString("\n===  ===\n")
	output.WriteString(fmt.Sprintf(": %d\n", len(envs)))
	output.WriteString(fmt.Sprintf(": %d\n", len(sensitiveVars)))

	//
	shortVars, longVars := 0, 0
	for _, env := range envs {
		if len(env) < 50 {
			shortVars++
		} else {
			longVars++
		}
	}
	output.WriteString(fmt.Sprintf("(<50): %d\n", shortVars))
	output.WriteString(fmt.Sprintf("(≥50): %d\n", longVars))

	return &plugins.Result{
		Success: len(sensitiveVars) > 0,
		Output:  output.String(),
		Error:   nil,
	}
}

func init() {
	RegisterLocalPlugin("envinfo", func() Plugin {
		return NewEnvInfoPlugin()
	})
}
