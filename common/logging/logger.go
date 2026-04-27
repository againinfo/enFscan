package logging

import (
	"fmt"
	"strings"
	"sync"
	"time"

	"github.com/fatih/color"
)

// LogEntry
type LogEntry struct {
	Level    LogLevel               `json:"level"`
	Time     time.Time              `json:"time"`
	Content  string                 `json:"content"`
	Source   string                 `json:"source"`
	Metadata map[string]interface{} `json:"metadata"`
}

// LoggerConfig
type LoggerConfig struct {
	Level        LogLevel                 `json:"level"`
	EnableColor  bool                     `json:"enable_color"`
	SlowOutput   bool                     `json:"slow_output"`
	ShowProgress bool                     `json:"show_progress"`
	StartTime    time.Time                `json:"start_time"`
	LevelColors  map[LogLevel]interface{} `json:"-"`
}

// DefaultLoggerConfig
func DefaultLoggerConfig() *LoggerConfig {
	return &LoggerConfig{
		Level:        DefaultLevel,
		EnableColor:  DefaultEnableColor,
		SlowOutput:   DefaultSlowOutput,
		ShowProgress: DefaultShowProgress,
		StartTime:    time.Now(),
		LevelColors:  GetDefaultLevelColors(),
	}
}

// Logger
type Logger struct {
	mu                sync.RWMutex
	config            *LoggerConfig
	startTime         time.Time
	coordinatedOutput func(string)
	initialized       bool
}

// NewLogger
func NewLogger(config *LoggerConfig) *Logger {
	if config == nil {
		config = DefaultLoggerConfig()
	}

	return &Logger{
		config:      config,
		startTime:   config.StartTime,
		initialized: true,
	}
}

// Initialize
func (l *Logger) Initialize() {
	l.mu.Lock()
	defer l.mu.Unlock()
	l.initialized = true
}

// SetCoordinatedOutput
func (l *Logger) SetCoordinatedOutput(outputFunc func(string)) {
	l.mu.Lock()
	defer l.mu.Unlock()
	l.coordinatedOutput = outputFunc
}

// Debug
func (l *Logger) Debug(msg string) {
	l.log(LevelDebug, msg)
}

// Base
func (l *Logger) Base(msg string) {
	l.log(LevelBase, msg)
}

// Info
func (l *Logger) Info(msg string) {
	l.log(LevelInfo, msg)
}

// Success
func (l *Logger) Success(msg string) {
	l.log(LevelSuccess, msg)
}

// Vuln /
func (l *Logger) Vuln(msg string) {
	l.log(LevelVuln, msg)
}

// Error
func (l *Logger) Error(msg string) {
	l.log(LevelError, msg)
}

// log
func (l *Logger) log(level LogLevel, content string) {
	l.mu.Lock()
	defer l.mu.Unlock()

	if !l.shouldLog(level) {
		return
	}

	//
	prefix := l.getLevelPrefix(level)

	//
	if strings.Contains(content, "\n") {
		lines := strings.Split(content, "\n")
		var formattedLines []string
		for _, line := range lines {
			if line != "" {
				formattedLines = append(formattedLines, fmt.Sprintf("%s %s", prefix, line))
			}
		}
		logMsg := strings.Join(formattedLines, "\n")
		l.outputMessage(level, logMsg)
	} else {
		logMsg := fmt.Sprintf("%s %s", prefix, content)
		l.outputMessage(level, logMsg)
	}

	//
	if l.config.SlowOutput {
		time.Sleep(SlowOutputDelay)
	}
}

// shouldLog
//
//	>=  Error
func (l *Logger) shouldLog(level LogLevel) bool {
	// Error
	if level == LevelError {
		return true
	}
	//  >=
	return level >= l.config.Level
}

// outputMessage
func (l *Logger) outputMessage(level LogLevel, logMsg string) {
	if l.coordinatedOutput != nil {
		//
		if l.config.EnableColor {
			if colorAttr, ok := l.config.LevelColors[level]; ok {
				if attr, ok := colorAttr.(color.Attribute); ok {
					coloredMsg := color.New(attr).Sprint(logMsg)
					l.coordinatedOutput(coloredMsg)
					return
				}
			}
		}
		l.coordinatedOutput(logMsg)
	} else {
		//
		if l.config.EnableColor {
			if colorAttr, ok := l.config.LevelColors[level]; ok {
				if attr, ok := colorAttr.(color.Attribute); ok {
					_, _ = color.New(attr).Println(logMsg)
					return
				}
			}
		}
		fmt.Println(logMsg)
	}
}

// formatElapsedTime
func (l *Logger) formatElapsedTime(elapsed time.Duration) string {
	switch {
	case elapsed < MaxMillisecondDisplay:
		return fmt.Sprintf("%dms", elapsed.Milliseconds())
	case elapsed < MaxSecondDisplay:
		return fmt.Sprintf("%.1fs", elapsed.Seconds())
	case elapsed < MaxMinuteDisplay:
		minutes := int(elapsed.Minutes())
		seconds := int(elapsed.Seconds()) % 60
		return fmt.Sprintf("%dm%ds", minutes, seconds)
	default:
		hours := int(elapsed.Hours())
		minutes := int(elapsed.Minutes()) % 60
		seconds := int(elapsed.Seconds()) % 60
		return fmt.Sprintf("%dh%dm%ds", hours, minutes, seconds)
	}
}

// getLevelPrefix
func (l *Logger) getLevelPrefix(level LogLevel) string {
	switch level {
	case LevelDebug:
		return PrefixDebug
	case LevelInfo:
		return PrefixInfo
	case LevelSuccess:
		return PrefixSuccess
	case LevelVuln:
		return PrefixVuln
	case LevelError:
		return PrefixError
	default:
		return PrefixInfo //  Info
	}
}
