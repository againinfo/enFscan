package common

import (
	"errors"
	"fmt"
	"strings"
	"sync"
)

/*
globals.go -


 GetFlagVars()  GetGlobalConfig()
*/

// =============================================================================
//
// =============================================================================

// HostInfo  -
type HostInfo struct {
	Host string   //
	Port int      //
	URL  string   // URL
	Info []string //
}

// Target  host:port
func (h *HostInfo) Target() string {
	return fmt.Sprintf("%s:%d", h.Host, h.Port)
}

// =============================================================================
//
// =============================================================================

const (
	// DefaultThreadNum
	DefaultThreadNum = 600
	// DefaultTimeout ()
	DefaultTimeout = 3
	// DefaultScanMode
	DefaultScanMode = "all"
	// DefaultLanguage
	DefaultLanguage = "en"
	// DefaultLogLevel
	DefaultLogLevel = "base"
)

const (
	LogLevelAll             = "all"
	LogLevelError           = "error"
	LogLevelBase            = "base"
	LogLevelInfo            = "info"
	LogLevelSuccess         = "success"
	LogLevelDebug           = "debug"
	LogLevelInfoSuccess     = "info,success"
	LogLevelBaseInfoSuccess = "base,info,success"
)

// ldflags
var (
	version = "2.1.2"
	commit  = "unknown"
	date    = "unknown"
)

// ConfigGetGlobalConfig()

// ShellStateGetGlobalState()

// POCConfig/State

// =============================================================================
//
// =============================================================================

// -  errors.Is
var (
	ErrMaxPacketReached  = errors.New("max packet count reached")
	ErrPacketRateLimited = errors.New("packet rate limited")
)

// PacketLimitError
type PacketLimitError struct {
	Sentinel error // ErrMaxPacketReached  ErrPacketRateLimited
	Limit    int64
	Current  int64
}

func (e *PacketLimitError) Error() string {
	if e.Sentinel == ErrMaxPacketReached {
		return fmt.Sprintf(": %d", e.Limit)
	}
	return fmt.Sprintf(": %d/", e.Limit)
}

func (e *PacketLimitError) Unwrap() error {
	return e.Sentinel
}

// =============================================================================
//
// =============================================================================

// CanSendPacketWith  -
// : (, )
func CanSendPacketWith(config *Config, state *State) (bool, error) {
	//
	maxPacketCount := config.Network.MaxPacketCount
	if maxPacketCount > 0 {
		currentTotal := state.GetPacketCount()
		if currentTotal >= maxPacketCount {
			return false, &PacketLimitError{
				Sentinel: ErrMaxPacketReached,
				Limit:    maxPacketCount,
				Current:  currentTotal,
			}
		}
	}

	//
	return state.CheckAndIncrementPacketRate(config.Network.PacketRateLimit)
}

// CanSendPacket API -
//
//	CanSendPacketWithstring
func CanSendPacket() (bool, string) {
	ok, err := CanSendPacketWith(GetGlobalConfig(), GetGlobalState())
	if err != nil {
		return ok, err.Error()
	}
	return ok, ""
}

// =============================================================================
//  Config  State
// =============================================================================

var (
	// globalConfig
	globalConfig *Config

	// globalState
	globalState *State

	// globalMu
	globalMu sync.RWMutex
)

// GetGlobalConfig
func GetGlobalConfig() *Config {
	globalMu.RLock()
	cfg := globalConfig
	globalMu.RUnlock()

	if cfg != nil {
		return cfg
	}

	//
	globalMu.Lock()
	defer globalMu.Unlock()

	//
	if globalConfig == nil {
		globalConfig = NewConfig()
	}
	return globalConfig
}

// SetGlobalConfig
func SetGlobalConfig(cfg *Config) {
	globalMu.Lock()
	globalConfig = cfg
	globalMu.Unlock()
}

// GetGlobalState
func GetGlobalState() *State {
	globalMu.RLock()
	st := globalState
	globalMu.RUnlock()

	if st != nil {
		return st
	}

	//
	globalMu.Lock()
	defer globalMu.Unlock()

	//
	if globalState == nil {
		globalState = NewState()
	}
	return globalState
}

// SetGlobalState
func SetGlobalState(state *State) {
	globalMu.Lock()
	globalState = state
	globalMu.Unlock()
}

// =============================================================================
//
// =============================================================================

// ContainsAny
func ContainsAny(s string, substrs ...string) bool {
	for _, substr := range substrs {
		if strings.Contains(s, substr) {
			return true
		}
	}
	return false
}
