package common

import (
	"fmt"
)

/*
initialize.go -


 → FlagVars → BuildConfig() → Config + State
*/

// InitResult
type InitResult struct {
	Config *Config
	State  *State
	Info   *HostInfo
}

// Initialize
//
//	BuildConfig → InitOutput
func Initialize(info *HostInfo) (*InitResult, error) {
	// 1.
	InitLogger()

	// 2.  FlagVars  Config  State
	cfg, state, err := BuildConfig(GetFlagVars(), info)
	if err != nil {
		return nil, fmt.Errorf(": %w", err)
	}

	// 3.
	SetGlobalConfig(cfg)
	SetGlobalState(state)

	// 4.
	if err := InitOutput(); err != nil {
		return nil, fmt.Errorf(": %w", err)
	}

	return &InitResult{
		Config: cfg,
		State:  state,
		Info:   info,
	}, nil
}

// ValidateExclusiveParams
//
//	-h-u-local
func ValidateExclusiveParams(info *HostInfo) error {
	paramCount := 0
	var activeParam string

	fv := GetFlagVars()

	if info.Host != "" {
		paramCount++
		activeParam = "-h"
	}
	if fv.TargetURL != "" {
		paramCount++
		if activeParam != "" {
			activeParam += "  -u"
		} else {
			activeParam = "-u"
		}
	}
	if fv.LocalPlugin != "" {
		paramCount++
		if activeParam != "" {
			activeParam += "  -local"
		} else {
			activeParam = "-local"
		}
	}

	if paramCount > 1 {
		return fmt.Errorf(" %s \n  -h: \n  -u: Web URL\n  -local: ", activeParam)
	}

	return nil
}

// Cleanup
func Cleanup() error {
	return CloseOutput()
}
