package common

import (
	"fmt"
	"os"
	"strings"
	"sync"
	"sync/atomic"
	"time"
	"unicode/utf8"

	"golang.org/x/term"

	"github.com/shadow1ng/fscan/common/i18n"
)

const defaultTerminalWidth = 80

/*
ProgressManager.go -



*/

// ProgressManager
type ProgressManager struct {
	mu              sync.RWMutex
	enabled         bool
	total           int64
	current         int64
	description     string
	startTime       time.Time
	isActive        bool
	terminalHeight  int
	reservedLines   int //
	lastContentLine int //

	//
	outputMutex sync.Mutex

	//
	spinnerIndex     int
	lastActivity     time.Time
	activityTicker   *time.Ticker
	stopActivityChan chan struct{}

	//  Windows
	lastRenderedPercent int
}

// =============================================================================
// ANSI
// =============================================================================

const (
	// AnsiClearLine  -
	AnsiClearLine = "\033[2K\r"
	// AnsiMoveCursor N
	AnsiMoveCursor = "\033[%dA"

	// AnsiRed  -
	AnsiRed = "\033[31m"
	// AnsiGreen
	AnsiGreen = "\033[32m"
	// AnsiYellow
	AnsiYellow = "\033[33m"
	// AnsiCyan
	AnsiCyan = "\033[36m"
	// AnsiGray
	AnsiGray = "\033[90m"
	// AnsiReset
	AnsiReset = "\033[0m"
)

var (
	globalProgressManager *ProgressManager
	progressMutex         sync.Mutex

	//
	spinnerChars = []string{"|", "/", "-", "\\"}

	//
	activityUpdateInterval = 500 * time.Millisecond
)

// GetProgressManager
func GetProgressManager() *ProgressManager {
	progressMutex.Lock()
	defer progressMutex.Unlock()

	if globalProgressManager == nil {
		globalProgressManager = &ProgressManager{
			enabled:        true,
			reservedLines:  2, // 2 +
			terminalHeight: getTerminalHeight(),
		}
	}
	return globalProgressManager
}

// InitProgress
func (pm *ProgressManager) InitProgress(total int64, description string) {
	fv := GetFlagVars()
	if fv.DisableProgress || fv.Silent {
		pm.enabled = false
		return
	}

	pm.mu.Lock()
	defer pm.mu.Unlock()

	pm.total = total
	pm.current = 0
	pm.description = description
	pm.startTime = time.Now()
	pm.isActive = true
	pm.enabled = true
	pm.lastActivity = time.Now()
	pm.spinnerIndex = 0
	pm.lastRenderedPercent = -1 //

	//
	pm.setupProgressSpace()

	//
	pm.startActivityIndicator()

	//
	pm.renderProgress()
}

// UpdateProgress
func (pm *ProgressManager) UpdateProgress(increment int64) {
	if !pm.enabled || !pm.isActive {
		return
	}

	pm.mu.Lock()
	defer pm.mu.Unlock()

	pm.current += increment
	if pm.current > pm.total {
		pm.current = pm.total
	}

	//
	pm.lastActivity = time.Now()

	pm.renderProgress()
}

// =============================================================================================
// SetProgress
// =============================================================================================

// FinishProgress
func (pm *ProgressManager) FinishProgress() {
	if !pm.enabled || !pm.isActive {
		return
	}

	pm.mu.Lock()
	defer pm.mu.Unlock()

	pm.current = pm.total
	pm.renderProgress()

	//
	pm.stopActivityIndicator()

	//
	pm.showCompletionInfo()

	//
	pm.clearProgressArea()
	pm.isActive = false
}

// setupProgressSpace
func (pm *ProgressManager) setupProgressSpace() {
	//
	//
	pm.lastContentLine = 0
}

// =============================================================================================
// moveToContentArea  moveToProgressLine
// =============================================================================================

// renderProgress
func (pm *ProgressManager) renderProgress() {
	pm.outputMutex.Lock()
	defer pm.outputMutex.Unlock()

	pm.renderProgressUnsafe()
}

// generateProgressBar
func (pm *ProgressManager) generateProgressBar() string {
	termWidth := getTerminalWidth()

	//
	packetInfo := pm.getPacketInfo()

	if pm.total == 0 {
		spinner := pm.getActivityIndicator()
		base := fmt.Sprintf("%s %s ...", pm.description, spinner)
		if packetInfo != "" {
			return base + " " + packetInfo
		}
		return base
	}

	percentage := float64(pm.current) / float64(pm.total) * 100
	elapsed := time.Since(pm.startTime)

	//
	speed := float64(pm.current) / elapsed.Seconds()
	speedStr := ""
	if speed > 0 {
		speedStr = fmt.Sprintf(" %.0f/s", speed)
	}

	//
	var eta string
	if pm.current > 0 && pm.current < pm.total {
		totalTime := elapsed * time.Duration(pm.total) / time.Duration(pm.current)
		remaining := totalTime - elapsed
		if remaining > 0 {
			eta = fmt.Sprintf(" ETA:%s", formatDuration(remaining))
		}
	}

	//
	spinner := pm.getActivityIndicator()

	//
	fixedPart := fmt.Sprintf("%s %s %5.1f%% [] (%d/%d)%s%s %s",
		pm.description, spinner, percentage, pm.current, pm.total, speedStr, eta, packetInfo)
	fixedWidth := displayWidth(fixedPart)

	// 2
	barWidth := termWidth - fixedWidth - 2
	if barWidth < 10 {
		barWidth = 10 //
	}
	if barWidth > 30 {
		barWidth = 30 //
	}

	//
	filled := int(percentage * float64(barWidth) / 100)
	if filled > barWidth {
		filled = barWidth
	}

	bar := "[" + strings.Repeat("=", filled)
	if filled < barWidth {
		bar += ">"
		bar += strings.Repeat("-", barWidth-filled-1)
	}
	bar += "]"

	//
	result := fmt.Sprintf("%s %s %5.1f%% %s (%d/%d)%s%s",
		pm.description, spinner, percentage, bar, pm.current, pm.total, speedStr, eta)

	if packetInfo != "" {
		result += " " + packetInfo
	}

	return result
}

// getPacketInfo
func (pm *ProgressManager) getPacketInfo() string {
	packetCount := GetGlobalState().GetPacketCount()
	if packetCount == 0 {
		return ""
	}

	tcpSuccess := GetGlobalState().GetTCPSuccessPacketCount()
	tcpFailed := GetGlobalState().GetTCPFailedPacketCount()

	// TCP:/
	if tcpSuccess > 0 || tcpFailed > 0 {
		return fmt.Sprintf("TCP:%d/%d", tcpSuccess, tcpFailed)
	}

	return fmt.Sprintf("Pkt:%d", packetCount)
}

// showCompletionInfo
func (pm *ProgressManager) showCompletionInfo() {
	elapsed := time.Since(pm.startTime)

	//
	fmt.Print("\n")

	completionMsg := i18n.GetText("progress_scan_completed")
	if GetFlagVars().NoColor {
		fmt.Printf("[] %s %d/%d (: %s)\n",
			completionMsg, pm.total, pm.total, formatDuration(elapsed))
	} else {
		fmt.Printf("%s[] %s %d/%d%s %s(: %s)%s\n",
			AnsiGreen, completionMsg, pm.total, pm.total, AnsiReset,
			AnsiGray, formatDuration(elapsed), AnsiReset)
	}
}

// clearProgressArea
func (pm *ProgressManager) clearProgressArea() {
	//
	fmt.Print(AnsiClearLine)
}

// IsActive
func (pm *ProgressManager) IsActive() bool {
	pm.mu.RLock()
	defer pm.mu.RUnlock()
	return pm.isActive && pm.enabled
}

// getTerminalHeight
func getTerminalHeight() int {
	return 0
}

// getTerminalWidth
func getTerminalWidth() int {
	width, _, err := term.GetSize(int(os.Stdout.Fd()))
	if err != nil || width <= 0 {
		return defaultTerminalWidth
	}
	return width
}

// displayWidth 2
func displayWidth(s string) int {
	width := 0
	for _, r := range s {
		if r >= 0x4E00 && r <= 0x9FFF || // CJK
			r >= 0x3000 && r <= 0x303F || // CJK
			r >= 0xFF00 && r <= 0xFFEF { //
			width += 2
		} else if r >= 0x2600 && r <= 0x27BF || //
			r >= 0x2700 && r <= 0x27BF { //
			width += 2
		} else {
			width += 1
		}
	}
	return width
}

// truncateToWidth
func truncateToWidth(s string, maxWidth int) string {
	if maxWidth <= 0 {
		return ""
	}

	currentWidth := 0
	result := strings.Builder{}

	for _, r := range s {
		var charWidth int
		if r >= 0x4E00 && r <= 0x9FFF ||
			r >= 0x3000 && r <= 0x303F ||
			r >= 0xFF00 && r <= 0xFFEF ||
			r >= 0x2600 && r <= 0x27BF ||
			r >= 0x2700 && r <= 0x27BF {
			charWidth = 2
		} else {
			charWidth = 1
		}

		if currentWidth+charWidth > maxWidth {
			break
		}
		result.WriteRune(r)
		currentWidth += charWidth
	}

	return result.String()
}

// stripAnsiCodes  ANSI
func stripAnsiCodes(s string) string {
	result := strings.Builder{}
	inEscape := false

	for i := 0; i < len(s); {
		if s[i] == '\033' && i+1 < len(s) && s[i+1] == '[' {
			inEscape = true
			i += 2
			continue
		}
		if inEscape {
			if (s[i] >= 'A' && s[i] <= 'Z') || (s[i] >= 'a' && s[i] <= 'z') {
				inEscape = false
			}
			i++
			continue
		}
		r, size := utf8.DecodeRuneInString(s[i:])
		result.WriteRune(r)
		i += size
	}

	return result.String()
}

// formatDuration
func formatDuration(d time.Duration) string {
	if d < time.Minute {
		return fmt.Sprintf("%.1fs", d.Seconds())
	}
	if d < time.Hour {
		return fmt.Sprintf("%.1fm", d.Minutes())
	}
	return fmt.Sprintf("%.1fh", d.Hours())
}

// InitProgressBar
func InitProgressBar(total int64, description string) {
	GetProgressManager().InitProgress(total, description)
}

// UpdateProgressBar
func UpdateProgressBar(increment int64) {
	GetProgressManager().UpdateProgress(increment)
}

// =============================================================================================
// SetProgressBar
// =============================================================================================

// FinishProgressBar
func FinishProgressBar() {
	GetProgressManager().FinishProgress()
}

// IsProgressActive
func IsProgressActive() bool {
	return GetProgressManager().IsActive()
}

// GetProgressPercent  (0-100)
func GetProgressPercent() float64 {
	return GetProgressManager().GetPercent()
}

// GetPercent
func (pm *ProgressManager) GetPercent() float64 {
	pm.mu.RLock()
	defer pm.mu.RUnlock()

	if !pm.isActive || pm.total == 0 {
		return 0
	}
	return float64(pm.current) / float64(pm.total) * 100
}

// =============================================================================
//
// =============================================================================

// LogWithProgress
func LogWithProgress(message string) {
	pm := GetProgressManager()
	if !pm.IsActive() {
		//
		fmt.Println(message)
		return
	}

	pm.outputMutex.Lock()
	defer pm.outputMutex.Unlock()

	//
	// Windows  progress_manager_win.go  ANSI
	fmt.Print(AnsiClearLine)

	//
	fmt.Println(message)

	//  UpdateProgress
}

// renderProgressUnsafe
func (pm *ProgressManager) renderProgressUnsafe() {
	if !pm.enabled || !pm.isActive {
		return
	}

	//
	currentPercent := 0
	if pm.total > 0 {
		currentPercent = int((pm.current * 100) / pm.total)
	}

	//
	if currentPercent == pm.lastRenderedPercent && currentPercent < 100 {
		return
	}
	pm.lastRenderedPercent = currentPercent

	//
	termWidth := getTerminalWidth()

	//
	progressBar := pm.generateProgressBar()

	//  ANSI
	plainBar := stripAnsiCodes(progressBar)
	actualWidth := displayWidth(plainBar)

	//
	//  1
	maxWidth := termWidth - 1
	if actualWidth > maxWidth {
		//
		progressBar = truncateToWidth(plainBar, maxWidth)
	}

	//
	//
	clearStr := "\r" + strings.Repeat(" ", termWidth-1) + "\r"
	fmt.Print(clearStr)

	//
	if GetFlagVars().NoColor {
		fmt.Print(progressBar)
	} else {
		fmt.Printf("%s%s%s", AnsiCyan, progressBar, AnsiReset)
	}

	//
	_ = os.Stdout.Sync()
}

// =============================================================================
//
// =============================================================================

// startActivityIndicator
func (pm *ProgressManager) startActivityIndicator() {
	//
	if pm.activityTicker != nil {
		return
	}

	pm.activityTicker = time.NewTicker(activityUpdateInterval)
	pm.stopActivityChan = make(chan struct{})

	go func() {
		for {
			select {
			case <-pm.activityTicker.C:
				//
				if pm.isActive && pm.enabled {
					pm.mu.Lock()
					pm.spinnerIndex = (pm.spinnerIndex + 1) % len(spinnerChars)
					pm.mu.Unlock()

					//
					//
					if time.Since(pm.lastActivity) > 2*time.Second {
						pm.renderProgress()
					}
				}
			case <-pm.stopActivityChan:
				return
			}
		}
	}()
}

// stopActivityIndicator
func (pm *ProgressManager) stopActivityIndicator() {
	if pm.activityTicker != nil {
		pm.activityTicker.Stop()
		pm.activityTicker = nil
	}

	if pm.stopActivityChan != nil {
		close(pm.stopActivityChan)
		pm.stopActivityChan = nil
	}
}

// getActivityIndicator
func (pm *ProgressManager) getActivityIndicator() string {
	// 2
	if time.Since(pm.lastActivity) <= 2*time.Second {
		return "●" //
	}

	//
	return spinnerChars[pm.spinnerIndex]
}

// =============================================================================
//  ( concurrency_monitor.go )
// =============================================================================

/*
ConcurrencyMonitor -


1.  (-t )
2.  (-mt )
*/

// ConcurrencyMonitor
type ConcurrencyMonitor struct {
	//
	activePluginTasks int64 //
	totalPluginTasks  int64 //

	//  -
}

//  PluginConnectionInfo  -

var (
	globalConcurrencyMonitor *ConcurrencyMonitor
	concurrencyMutex         sync.Once
)

// GetConcurrencyMonitor
func GetConcurrencyMonitor() *ConcurrencyMonitor {
	concurrencyMutex.Do(func() {
		globalConcurrencyMonitor = &ConcurrencyMonitor{
			activePluginTasks: 0,
			totalPluginTasks:  0,
		}
	})
	return globalConcurrencyMonitor
}

// =============================================================================
//
// =============================================================================

// StartPluginTask
func (m *ConcurrencyMonitor) StartPluginTask() {
	atomic.AddInt64(&m.activePluginTasks, 1)
	atomic.AddInt64(&m.totalPluginTasks, 1)
}

// FinishPluginTask
func (m *ConcurrencyMonitor) FinishPluginTask() {
	atomic.AddInt64(&m.activePluginTasks, -1)
}

// GetPluginTaskStats
func (m *ConcurrencyMonitor) GetPluginTaskStats() (active int64, total int64) {
	return atomic.LoadInt64(&m.activePluginTasks), atomic.LoadInt64(&m.totalPluginTasks)
}

// =============================================================================
//  -
// =============================================================================

//  Reset

// GetConcurrencyStatus
func (m *ConcurrencyMonitor) GetConcurrencyStatus() string {
	activePlugins, _ := m.GetPluginTaskStats()

	if activePlugins == 0 {
		return ""
	}

	return fmt.Sprintf("%s:%d", i18n.GetText("concurrency_plugin"), activePlugins)
}

//  GetDetailedStatus
