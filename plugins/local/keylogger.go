//go:build (plugin_keylogger || !plugin_selective) && !no_local

package local

import (
	"context"
	"fmt"
	"os"
	"runtime"
	"strings"
	"sync"
	"time"

	"github.com/shadow1ng/fscan/common"
	"github.com/shadow1ng/fscan/common/i18n"
	"github.com/shadow1ng/fscan/plugins"
)

// KeyloggerPlugin
//
// -
// -
// -
type KeyloggerPlugin struct {
	plugins.BasePlugin
	isRunning   bool
	stopChan    chan struct{}
	keyBuffer   []string
	bufferMutex sync.RWMutex
}

// NewKeyloggerPlugin
func NewKeyloggerPlugin() *KeyloggerPlugin {
	return &KeyloggerPlugin{
		BasePlugin: plugins.NewBasePlugin("keylogger"),
		stopChan:   make(chan struct{}),
		keyBuffer:  make([]string, 0),
	}
}

// Scan  -
func (p *KeyloggerPlugin) Scan(ctx context.Context, info *common.HostInfo, config *common.Config, state *common.State) *plugins.Result {
	var output strings.Builder

	// config
	outputFile := config.LocalExploit.KeyloggerOutputFile
	if outputFile == "" {
		outputFile = "keylog.txt"
	}

	output.WriteString("===  ===\n")
	output.WriteString(fmt.Sprintf(": %s\n", outputFile))
	output.WriteString(fmt.Sprintf(": %s\n\n", runtime.GOOS))

	//
	if err := p.checkOutputFilePermissions(outputFile); err != nil {
		output.WriteString(fmt.Sprintf(": %v\n", err))
		return &plugins.Result{
			Success: false,
			Output:  output.String(),
			Error:   err,
		}
	}

	//
	if err := p.checkPlatformRequirements(); err != nil {
		output.WriteString(fmt.Sprintf(": %v\n", err))
		return &plugins.Result{
			Success: false,
			Output:  output.String(),
			Error:   err,
		}
	}

	//
	err := p.startKeylogging(ctx, outputFile)
	if err != nil {
		output.WriteString(fmt.Sprintf(": %v\n", err))
		return &plugins.Result{
			Success: false,
			Output:  output.String(),
			Error:   err,
		}
	}

	//
	output.WriteString("✓ \n")
	output.WriteString(fmt.Sprintf(": %d\n", len(p.keyBuffer)))
	output.WriteString(fmt.Sprintf(": %s\n", outputFile))

	common.LogSuccess(i18n.Tr("keylogger_success", len(p.keyBuffer)))

	return &plugins.Result{
		Success: true,
		Type:    plugins.ResultTypeService,
		Output:  output.String(),
		Error:   nil,
	}
}

// startKeylogging
func (p *KeyloggerPlugin) startKeylogging(ctx context.Context, outputFile string) error {
	p.isRunning = true
	defer func() {
		p.isRunning = false
	}()

	//
	var err error
	switch runtime.GOOS {
	case "windows":
		err = p.startWindowsKeylogging(ctx)
	case "linux":
		err = p.startLinuxKeylogging(ctx)
	case "darwin":
		err = p.startDarwinKeylogging(ctx)
	default:
		err = fmt.Errorf(": %s", runtime.GOOS)
	}

	if err != nil {
		return fmt.Errorf(": %w", err)
	}

	//
	if err := p.saveKeysToFile(outputFile); err != nil {
		common.LogError(i18n.Tr("keylogger_save_failed", err))
	}

	return nil
}

// checkOutputFilePermissions
func (p *KeyloggerPlugin) checkOutputFilePermissions(outputFile string) error {
	file, err := os.OpenFile(outputFile, os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0600)
	if err != nil {
		return fmt.Errorf(" %s: %w", outputFile, err)
	}
	_ = file.Close()
	return nil
}

// checkPlatformRequirements
func (p *KeyloggerPlugin) checkPlatformRequirements() error {
	switch runtime.GOOS {
	case "windows":
		return p.checkWindowsRequirements()
	case "linux":
		return p.checkLinuxRequirements()
	case "darwin":
		return p.checkDarwinRequirements()
	default:
		return fmt.Errorf(": %s", runtime.GOOS)
	}
}

// addKeyToBuffer
func (p *KeyloggerPlugin) addKeyToBuffer(key string) {
	p.bufferMutex.Lock()
	defer p.bufferMutex.Unlock()

	timestamp := time.Now().Format("2006-01-02 15:04:05")
	entry := fmt.Sprintf("[%s] %s", timestamp, key)
	p.keyBuffer = append(p.keyBuffer, entry)
}

// saveKeysToFile
func (p *KeyloggerPlugin) saveKeysToFile(outputFile string) error {
	p.bufferMutex.RLock()
	defer p.bufferMutex.RUnlock()

	if len(p.keyBuffer) == 0 {
		common.LogInfo(i18n.GetText("keylogger_no_input"))
		return nil
	}

	file, err := os.OpenFile(outputFile, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0600)
	if err != nil {
		return fmt.Errorf(": %w", err)
	}
	defer func() { _ = file.Close() }()

	//
	header := "===  ===\n"
	header += fmt.Sprintf(": %s\n", time.Now().Format("2006-01-02 15:04:05"))
	header += fmt.Sprintf(": %s\n", runtime.GOOS)
	header += fmt.Sprintf(": %d\n", len(p.keyBuffer))
	header += "========================\n\n"

	if _, err := file.WriteString(header); err != nil {
		return fmt.Errorf(": %w", err)
	}

	//
	for _, entry := range p.keyBuffer {
		if _, err := file.WriteString(entry + "\n"); err != nil {
			return fmt.Errorf(": %w", err)
		}
	}

	return nil
}

// -
func (p *KeyloggerPlugin) startWindowsKeylogging(ctx context.Context) error {
	// Windows
	// Windows API
	p.addKeyToBuffer(" - Windows")

	//
	select {
	case <-ctx.Done():
		return ctx.Err()
	case <-time.After(5 * time.Second):
		//
	}

	return nil
}

func (p *KeyloggerPlugin) startLinuxKeylogging(ctx context.Context) error {
	// Linux
	// /dev/input/event*
	p.addKeyToBuffer(" - Linux")

	//
	select {
	case <-ctx.Done():
		return ctx.Err()
	case <-time.After(5 * time.Second):
		//
	}

	return nil
}

func (p *KeyloggerPlugin) startDarwinKeylogging(ctx context.Context) error {
	// macOS
	// Core Graphics
	p.addKeyToBuffer(" - macOS")

	//
	select {
	case <-ctx.Done():
		return ctx.Err()
	case <-time.After(5 * time.Second):
		//
	}

	return nil
}

// -
func (p *KeyloggerPlugin) checkWindowsRequirements() error {
	// Windows
	return nil
}

func (p *KeyloggerPlugin) checkLinuxRequirements() error {
	// Linux
	return nil
}

func (p *KeyloggerPlugin) checkDarwinRequirements() error {
	// macOS
	return nil
}

func init() {
	RegisterLocalPlugin("keylogger", func() Plugin {
		return NewKeyloggerPlugin()
	})
}
