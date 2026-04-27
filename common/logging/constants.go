package logging

/*
constants.go -

common/logging
*/

import (
	"time"

	"github.com/fatih/color"
)

// =============================================================================
//  -
// =============================================================================

// LogLevel
type LogLevel int

// Debug < Base < Info < Success < Vuln < Error
const (
	LevelDebug   LogLevel = 0 //
	LevelBase    LogLevel = 1 //
	LevelInfo    LogLevel = 2 //
	LevelSuccess LogLevel = 3 // Web
	LevelVuln    LogLevel = 4 //
	LevelError   LogLevel = 5 //
)

const (
	LevelAll             LogLevel = LevelDebug // ALL  Debug
	LevelInfoSuccess     LogLevel = LevelInfo  //  Info
	LevelBaseInfoSuccess LogLevel = LevelBase  //  Base
)

// =============================================================================
//  (Formatter.go)
// =============================================================================

const (
	// MaxMillisecondDisplay
	MaxMillisecondDisplay = time.Second
	// MaxSecondDisplay
	MaxSecondDisplay = time.Minute
	// MaxMinuteDisplay
	MaxMinuteDisplay = time.Hour

	// SlowOutputDelay
	SlowOutputDelay = 50 * time.Millisecond

	// ProgressClearDelay
	ProgressClearDelay = 10 * time.Millisecond
)

// =============================================================================
//  (Formatter.go)
// =============================================================================

const (
	// PrefixDebug
	PrefixDebug = "[.]"
	// PrefixInfo
	PrefixInfo = "[*]"
	// PrefixSuccess
	PrefixSuccess = "[+]"
	// PrefixVuln /
	PrefixVuln = "[!]"
	// PrefixError
	PrefixError = "[-]"
)

// =============================================================================
//
// =============================================================================

const (
	// DefaultLevel
	DefaultLevel = LevelAll
	// DefaultEnableColor
	DefaultEnableColor = true
	// DefaultSlowOutput
	DefaultSlowOutput = false
	// DefaultShowProgress
	DefaultShowProgress = true
)

// =============================================================================
//
// =============================================================================

// GetDefaultLevelColors
func GetDefaultLevelColors() map[LogLevel]interface{} {
	return map[LogLevel]interface{}{
		LevelError:   color.FgYellow, //
		LevelVuln:    color.FgRed,    // /
		LevelBase:    color.FgWhite,  //
		LevelInfo:    color.FgWhite,  //
		LevelSuccess: color.FgGreen,  // Web
		LevelDebug:   color.FgWhite,  //
	}
}
