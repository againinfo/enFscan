//go:build (plugin_avdetect || !plugin_selective) && !no_local

package local

import (
	"context"
	_ "embed"
	"encoding/json"
	"fmt"
	"os/exec"
	"runtime"
	"strings"

	"github.com/shadow1ng/fscan/common"
	"github.com/shadow1ng/fscan/common/i18n"
	"github.com/shadow1ng/fscan/plugins"
)

//go:embed auto.json
var avDatabase []byte

// AVProduct AV
type AVProduct struct {
	Processes []string `json:"processes"`
	URL       string   `json:"url"`
}

// AVDetectPlugin
// "" - AV
// - JSONAV
// -
// -
type AVDetectPlugin struct {
	plugins.BasePlugin
	avProducts map[string]AVProduct
}

// NewAVDetectPlugin AV
func NewAVDetectPlugin() *AVDetectPlugin {
	plugin := &AVDetectPlugin{
		BasePlugin: plugins.NewBasePlugin("avdetect"),
		avProducts: make(map[string]AVProduct),
	}

	// AV
	if err := json.Unmarshal(avDatabase, &plugin.avProducts); err != nil {
		common.LogError(i18n.Tr("avdetect_load_failed", err))
	} else {
		common.LogInfo(i18n.Tr("avdetect_loaded", len(plugin.avProducts)))
	}

	return plugin
}

// Scan AV/EDR -
func (p *AVDetectPlugin) Scan(ctx context.Context, info *common.HostInfo, config *common.Config, state *common.State) *plugins.Result {
	var output strings.Builder
	var detectedAVs []string

	output.WriteString("=== AV/EDR ===\n")

	//
	processes := p.getRunningProcesses()
	if len(processes) == 0 {
		return &plugins.Result{
			Success: false,
			Output:  "",
			Error:   fmt.Errorf(""),
		}
	}

	output.WriteString(fmt.Sprintf(": %d\n\n", len(processes)))

	// AV - JSON
	for avName, avProduct := range p.avProducts {
		var foundProcesses []string

		for _, avProcess := range avProduct.Processes {
			for _, runningProcess := range processes {
				// PID
				processName := runningProcess
				if strings.Contains(runningProcess, " (PID: ") {
					processName = strings.Split(runningProcess, " (PID: ")[0]
				}

				//
				if strings.Contains(strings.ToLower(processName), strings.ToLower(avProcess)) {
					foundProcesses = append(foundProcesses, runningProcess)
				}
			}
		}

		if len(foundProcesses) > 0 {
			detectedAVs = append(detectedAVs, avName)
			output.WriteString(fmt.Sprintf("✓  %s:\n", avName))

			common.LogSuccess(i18n.Tr("avdetect_found", avName, len(foundProcesses)))

			//
			for _, proc := range foundProcesses {
				output.WriteString(fmt.Sprintf("  - %s\n", proc))
				common.LogInfo(i18n.Tr("avdetect_process", proc))
			}
			output.WriteString("\n")
		}
	}

	//
	output.WriteString("===  ===\n")
	output.WriteString(fmt.Sprintf("AV: %d\n", len(detectedAVs)))

	if len(detectedAVs) > 0 {
		output.WriteString(": " + strings.Join(detectedAVs, ", ") + "\n")
	} else {
		output.WriteString("AV/EDR\n")
	}

	return &plugins.Result{
		Success: len(detectedAVs) > 0,
		Output:  output.String(),
		Error:   nil,
	}
}

// getRunningProcesses  -
func (p *AVDetectPlugin) getRunningProcesses() []string {
	var processes []string

	switch runtime.GOOS {
	case "windows":
		processes = p.getWindowsProcesses()
	case "linux", "darwin":
		processes = p.getUnixProcesses()
	default:
		//
		return processes
	}

	return processes
}

// getWindowsProcesses Windows - PID
func (p *AVDetectPlugin) getWindowsProcesses() []string {
	var processes []string

	// tasklist
	cmd := exec.Command("tasklist", "/fo", "csv", "/nh")
	output, err := cmd.Output()
	if err != nil {
		return processes
	}

	lines := strings.Split(string(output), "\n")
	for _, line := range lines {
		line = strings.TrimSpace(line)
		if line == "" {
			continue
		}

		// CSV,PID,,,
		if strings.HasPrefix(line, "\"") {
			parts := strings.Split(line, "\",\"")
			if len(parts) >= 2 {
				processName := strings.Trim(parts[0], "\"")
				pid := strings.Trim(parts[1], "\"")
				if processName != "" && pid != "" {
					//  (PID: xxxx)
					processInfo := fmt.Sprintf("%s (PID: %s)", processName, pid)
					processes = append(processes, processInfo)
				}
			}
		}
	}

	return processes
}

// getUnixProcesses Unix -
func (p *AVDetectPlugin) getUnixProcesses() []string {
	var processes []string

	// ps
	cmd := exec.Command("ps", "-eo", "comm")
	output, err := cmd.Output()
	if err != nil {
		return processes
	}

	lines := strings.Split(string(output), "\n")
	for _, line := range lines {
		line = strings.TrimSpace(line)
		if line != "" && line != "COMMAND" {
			processes = append(processes, line)
		}
	}

	return processes
}

func init() {
	RegisterLocalPlugin("avdetect", func() Plugin {
		return NewAVDetectPlugin()
	})
}
