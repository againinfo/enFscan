package common

/*
logger.go -

APIlogging
*/

import (
	"strings"
	"sync"

	"github.com/shadow1ng/fscan/common/logging"
)

var (
	globalLogger *logging.Logger
	loggerOnce   sync.Once
)

func getGlobalLogger() *logging.Logger {
	loggerOnce.Do(func() {
		fv := GetFlagVars()
		level := getLogLevelFromString(fv.LogLevel)
		config := &logging.LoggerConfig{
			Level:        level,
			EnableColor:  !fv.NoColor,
			SlowOutput:   false,
			ShowProgress: !fv.DisableProgress,
			StartTime:    GetGlobalState().GetStartTime(),
		}
		globalLogger = logging.NewLogger(config)
		globalLogger.SetCoordinatedOutput(LogWithProgress)
	})
	return globalLogger
}

func getLogLevelFromString(levelStr string) logging.LogLevel {
	switch strings.ToLower(levelStr) {
	case "all":
		return logging.LevelAll
	case "error":
		return logging.LevelError
	case "base":
		return logging.LevelBase
	case "info":
		return logging.LevelInfo
	case "success":
		return logging.LevelSuccess
	case "debug":
		return logging.LevelDebug
	case "info,success":
		return logging.LevelInfoSuccess
	case "base,info,success", "base_info_success":
		return logging.LevelBaseInfoSuccess
	default:
		return logging.LevelInfoSuccess
	}
}

// InitLogger
func InitLogger() {
	getGlobalLogger().Initialize()
}

// LogDebug
func LogDebug(msg string) { getGlobalLogger().Debug(msg) }

// LogInfo
func LogInfo(msg string) { getGlobalLogger().Info(msg) }

// LogSuccess Web
func LogSuccess(result string) { getGlobalLogger().Success(result) }

// LogVuln /
func LogVuln(result string) { getGlobalLogger().Vuln(result) }

// LogError
func LogError(errMsg string) { getGlobalLogger().Error(errMsg) }
