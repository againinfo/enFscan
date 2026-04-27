package logging

import (
	"fmt"
	"strings"
	"sync"
	"testing"
	"time"
)

/*
logger_test.go -

Logger

  -
  -
  -

"
"
*/

// =============================================================================
//
// =============================================================================

// captureOutput
type captureOutput struct {
	mu     sync.Mutex
	output []string
}

func (c *captureOutput) Write(msg string) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.output = append(c.output, msg)
}

func (c *captureOutput) Get() []string {
	c.mu.Lock()
	defer c.mu.Unlock()
	result := make([]string, len(c.output))
	copy(result, c.output)
	return result
}

func (c *captureOutput) Clear() {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.output = nil
}

// createTestLogger Logger
func createTestLogger(level LogLevel, enableColor bool) (*Logger, *captureOutput) {
	capture := &captureOutput{}
	config := &LoggerConfig{
		Level:        level,
		EnableColor:  enableColor,
		SlowOutput:   false, //
		ShowProgress: false,
		StartTime:    time.Now(),
		LevelColors:  GetDefaultLevelColors(),
	}
	logger := NewLogger(config)
	logger.SetCoordinatedOutput(capture.Write)
	return logger, capture
}

// =============================================================================
// Logger -
// =============================================================================

// TestNewLogger_DefaultConfig
func TestNewLogger_DefaultConfig(t *testing.T) {
	// nil
	logger := NewLogger(nil)

	if logger == nil {
		t.Fatal("NewLogger(nil) logger")
	}

	if logger.config == nil {
		t.Error("confignil")
	}

	if logger.config.Level != DefaultLevel {
		t.Errorf("Level = %v, want %v", logger.config.Level, DefaultLevel)
	}

	if !logger.initialized {
		t.Error("logger")
	}

	t.Logf("✓ ")
}

// TestNewLogger_CustomConfig
func TestNewLogger_CustomConfig(t *testing.T) {
	config := &LoggerConfig{
		Level:        LevelError,
		EnableColor:  false,
		SlowOutput:   true,
		ShowProgress: false,
		StartTime:    time.Now(),
		LevelColors:  GetDefaultLevelColors(),
	}

	logger := NewLogger(config)

	if logger.config.Level != LevelError {
		t.Errorf("Level = %v, want %v", logger.config.Level, LevelError)
	}

	if logger.config.EnableColor {
		t.Error("EnableColorfalse")
	}

	t.Logf("✓ ")
}

// TestLogger_AllLevels
func TestLogger_AllLevels(t *testing.T) {
	logger, capture := createTestLogger(LevelAll, false)

	tests := []struct {
		name    string
		logFunc func(string)
		message string
		wantMsg string
		wantPfx string
	}{
		{
			name:    "Debug",
			logFunc: logger.Debug,
			message: "debug message",
			wantMsg: "debug message",
			wantPfx: PrefixDebug,
		},
		{
			name:    "Base",
			logFunc: logger.Base,
			message: "base message",
			wantMsg: "base message",
			wantPfx: PrefixInfo, // Base  Info
		},
		{
			name:    "Info",
			logFunc: logger.Info,
			message: "info message",
			wantMsg: "info message",
			wantPfx: PrefixInfo,
		},
		{
			name:    "Success",
			logFunc: logger.Success,
			message: "success message",
			wantMsg: "success message",
			wantPfx: PrefixSuccess,
		},
		{
			name:    "Error",
			logFunc: logger.Error,
			message: "error message",
			wantMsg: "error message",
			wantPfx: PrefixError,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			capture.Clear()
			tt.logFunc(tt.message)

			output := capture.Get()
			if len(output) != 1 {
				t.Fatalf("1%d", len(output))
			}

			msg := output[0]
			if !strings.Contains(msg, tt.wantMsg) {
				t.Errorf(": %s\n: %s", tt.wantMsg, msg)
			}

			if !strings.Contains(msg, tt.wantPfx) {
				t.Errorf(": %s\n: %s", tt.wantPfx, msg)
			}

			//  +  +
			if !strings.HasPrefix(msg, tt.wantPfx) {
				t.Errorf(": %s\n: %s", tt.wantPfx, msg)
			}

			t.Logf("✓ %s : %s", tt.name, msg)
		})
	}
}

// =============================================================================
// Logger -
// =============================================================================

// TestLogger_LevelFiltering
func TestLogger_LevelFiltering(t *testing.T) {
	tests := []struct {
		name        string
		configLevel LogLevel
		logLevels   map[string]func(*Logger, string)
		wantOutput  map[string]bool // true
	}{
		{
			name:        "LevelAll - ",
			configLevel: LevelAll,
			logLevels: map[string]func(*Logger, string){
				"debug":   (*Logger).Debug,
				"base":    (*Logger).Base,
				"info":    (*Logger).Info,
				"success": (*Logger).Success,
				"error":   (*Logger).Error,
			},
			wantOutput: map[string]bool{
				"debug": true, "base": true, "info": true,
				"success": true, "error": true,
			},
		},
		{
			name:        "LevelError - ",
			configLevel: LevelError,
			logLevels: map[string]func(*Logger, string){
				"info":  (*Logger).Info,
				"error": (*Logger).Error,
			},
			wantOutput: map[string]bool{
				"info": false, "error": true,
			},
		},
		{
			name:        "LevelInfoSuccess - ",
			configLevel: LevelInfoSuccess,
			logLevels: map[string]func(*Logger, string){
				"base":    (*Logger).Base,
				"info":    (*Logger).Info,
				"success": (*Logger).Success,
				"error":   (*Logger).Error,
			},
			wantOutput: map[string]bool{
				"base": false, "info": true,
				"success": true, "error": true, // Error
			},
		},
		{
			name:        "LevelBaseInfoSuccess - ",
			configLevel: LevelBaseInfoSuccess,
			logLevels: map[string]func(*Logger, string){
				"debug":   (*Logger).Debug,
				"base":    (*Logger).Base,
				"info":    (*Logger).Info,
				"success": (*Logger).Success,
			},
			wantOutput: map[string]bool{
				"debug": false, "base": true,
				"info": true, "success": true,
			},
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			logger, capture := createTestLogger(tt.configLevel, false)

			for levelName, logFunc := range tt.logLevels {
				capture.Clear()
				logFunc(logger, levelName+" message")

				output := capture.Get()
				shouldOutput := tt.wantOutput[levelName]

				if shouldOutput && len(output) == 0 {
					t.Errorf("%s: ", levelName)
				}
				if !shouldOutput && len(output) > 0 {
					t.Errorf("%s: : %v", levelName, output)
				}
			}

			t.Logf("✓ %s ", tt.name)
		})
	}
}

// =============================================================================
// Logger -
// =============================================================================

// TestLogger_TimeFormatting
//
// formatElapsedTime
func TestLogger_TimeFormatting(t *testing.T) {
	tests := []struct {
		name    string
		elapsed time.Duration
		wantStr string
	}{
		{
			name:    "0",
			elapsed: 0,
			wantStr: "0ms",
		},
		{
			name:    "500",
			elapsed: 500 * time.Millisecond,
			wantStr: "500ms",
		},
		{
			name:    "999",
			elapsed: 999 * time.Millisecond,
			wantStr: "999ms",
		},
		{
			name:    "1",
			elapsed: 1 * time.Second,
			wantStr: "1.0s",
		},
		{
			name:    "30",
			elapsed: 30 * time.Second,
			wantStr: "30.0s",
		},
		{
			name:    "59",
			elapsed: 59 * time.Second,
			wantStr: "59.0s",
		},
		{
			name:    "1",
			elapsed: 1 * time.Minute,
			wantStr: "1m0s",
		},
		{
			name:    "530",
			elapsed: 5*time.Minute + 30*time.Second,
			wantStr: "5m30s",
		},
		{
			name:    "5959",
			elapsed: 59*time.Minute + 59*time.Second,
			wantStr: "59m59s",
		},
		{
			name:    "1",
			elapsed: 1 * time.Hour,
			wantStr: "1h0m0s",
		},
		{
			name:    "23045",
			elapsed: 2*time.Hour + 30*time.Minute + 45*time.Second,
			wantStr: "2h30m45s",
		},
	}

	//  formatElapsedTime
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			logger := NewLogger(nil)
			result := logger.formatElapsedTime(tt.elapsed)

			if result != tt.wantStr {
				t.Errorf("\n: %s\n: %s", tt.wantStr, result)
			}

			t.Logf("✓ %s → %s", tt.name, result)
		})
	}
}

// =============================================================================
// Logger -
// =============================================================================

// TestLogger_ConcurrentLogging
//
// goroutinepanic
func TestLogger_ConcurrentLogging(t *testing.T) {
	logger, capture := createTestLogger(LevelAll, false)

	numGoroutines := 100
	logsPerGoroutine := 10
	totalLogs := numGoroutines * logsPerGoroutine

	var wg sync.WaitGroup
	wg.Add(numGoroutines)

	//
	for i := 0; i < numGoroutines; i++ {
		go func(id int) {
			defer wg.Done()

			for j := 0; j < logsPerGoroutine; j++ {
				msg := fmt.Sprintf("goroutine-%d-log-%d", id, j)

				//
				switch j % 5 {
				case 0:
					logger.Debug(msg)
				case 1:
					logger.Info(msg)
				case 2:
					logger.Success(msg)
				case 3:
					logger.Error(msg)
				case 4:
					logger.Base(msg)
				}
			}
		}(i)
	}

	wg.Wait()

	//
	output := capture.Get()
	if len(output) != totalLogs {
		t.Errorf("%d%d",
			totalLogs, len(output))
	}

	//  "["
	for i, line := range output {
		if !strings.HasPrefix(line, "[") && !strings.HasPrefix(line, " ") {
			t.Errorf("%d: %s", i+1, line)
			break
		}
	}

	t.Logf("✓ %dgoroutine%d",
		numGoroutines, totalLogs)
}

// TestLogger_NoCoordinatedOutput
//
// coordinatedOutputnilfmt.Printlnpanic
func TestLogger_NoCoordinatedOutput(t *testing.T) {
	config := &LoggerConfig{
		Level:       LevelAll,
		EnableColor: false,
		StartTime:   time.Now(),
	}
	logger := NewLogger(config)
	//  coordinatedOutput

	// panicfmt.Println
	defer func() {
		if r := recover(); r != nil {
			t.Errorf("panic: %v", r)
		}
	}()

	logger.Info("test message")

	t.Logf("✓ fmt.Println")
}

// =============================================================================
// Logger -
// =============================================================================

// TestLogger_SingleLevels
//
//   - Error
func TestLogger_SingleLevels(t *testing.T) {
	tests := []struct {
		name        string
		configLevel LogLevel
		testLevels  map[string]func(*Logger, string)
		wantOutput  map[string]bool
	}{
		{
			name:        "LevelDebug - ",
			configLevel: LevelDebug,
			testLevels: map[string]func(*Logger, string){
				"debug":   (*Logger).Debug,
				"base":    (*Logger).Base,
				"info":    (*Logger).Info,
				"success": (*Logger).Success,
				"error":   (*Logger).Error,
			},
			wantOutput: map[string]bool{
				"debug": true, "base": true, "info": true,
				"success": true, "error": true, // Debug(0)
			},
		},
		{
			name:        "LevelBase - ",
			configLevel: LevelBase,
			testLevels: map[string]func(*Logger, string){
				"debug": (*Logger).Debug,
				"base":  (*Logger).Base,
				"info":  (*Logger).Info,
			},
			wantOutput: map[string]bool{
				"debug": false, "base": true, "info": true, // Base(1)
			},
		},
		{
			name:        "LevelInfo - ",
			configLevel: LevelInfo,
			testLevels: map[string]func(*Logger, string){
				"base": (*Logger).Base,
				"info": (*Logger).Info,
			},
			wantOutput: map[string]bool{
				"base": false, "info": true, // Info(2)
			},
		},
		{
			name:        "LevelSuccess - ",
			configLevel: LevelSuccess,
			testLevels: map[string]func(*Logger, string){
				"info":    (*Logger).Info,
				"success": (*Logger).Success,
			},
			wantOutput: map[string]bool{
				"info": false, "success": true, // Success(3)
			},
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			logger, capture := createTestLogger(tt.configLevel, false)

			for levelName, logFunc := range tt.testLevels {
				capture.Clear()
				logFunc(logger, levelName+" message")

				output := capture.Get()
				shouldOutput := tt.wantOutput[levelName]

				if shouldOutput && len(output) == 0 {
					t.Errorf("%s: ", levelName)
				}
				if !shouldOutput && len(output) > 0 {
					t.Errorf("%s: : %v", levelName, output)
				}
			}

			t.Logf("✓ %s ", tt.name)
		})
	}
}

// TestLogger_ColorOutput
//
// EnableColor
func TestLogger_ColorOutput(t *testing.T) {
	t.Run("", func(t *testing.T) {
		logger, capture := createTestLogger(LevelAll, false)
		logger.Info("test")

		output := capture.Get()
		if len(output) == 0 {
			t.Fatal("")
		}

		//
		if strings.Contains(output[0], "\033[") {
			t.Error("ANSI")
		}

		t.Logf("✓ ")
	})

	t.Run("", func(t *testing.T) {
		logger, capture := createTestLogger(LevelAll, true)
		logger.Info("test")

		output := capture.Get()
		if len(output) == 0 {
			t.Fatal("")
		}

		//
		// panic
		t.Logf("✓ : %s", output[0])
	})
}

// TestLogger_BackwardCompatibility
//
// LevelAll  LevelDebug
func TestLogger_BackwardCompatibility(t *testing.T) {
	config := &LoggerConfig{
		Level:        LevelAll, // LevelAll  LevelDebug
		EnableColor:  false,
		ShowProgress: false,
		StartTime:    time.Now(),
		LevelColors:  GetDefaultLevelColors(),
	}
	logger := NewLogger(config)
	capture := &captureOutput{}
	logger.SetCoordinatedOutput(capture.Write)

	// LevelAll
	logger.Debug("debug msg")
	logger.Info("info msg")
	logger.Error("error msg")

	output := capture.Get()
	if len(output) != 3 {
		t.Errorf("LevelAll3%d", len(output))
	}

	t.Logf("✓ LevelAll")
}

// TestLogger_Initialize
//
// Initializeinitialized
func TestLogger_Initialize(t *testing.T) {
	config := &LoggerConfig{
		Level:        LevelAll,
		EnableColor:  false,
		ShowProgress: false,
		StartTime:    time.Now(),
		LevelColors:  GetDefaultLevelColors(),
	}

	// loggerNewLogger
	logger := &Logger{
		config:      config,
		initialized: false, // false
	}

	//
	if logger.initialized {
		t.Error("logger")
	}

	// Initialize
	logger.Initialize()

	//
	if !logger.initialized {
		t.Error("Initialize")
	}

	t.Logf("✓ Initialize")
}
