package portfinger

import (
	_ "embed"
	"strings"
	"sync"
)

// ProbeString nmap
//
//go:embed nmap-service-probes.txt
var ProbeString string

// VScansync.Once
var (
	globalVScan  VScan
	globalNull   *Probe
	globalCommon *Probe
	vscanOnce    sync.Once
)

// Init VScan
func (vs *VScan) Init() {
	vs.parseProbesFromContent(ProbeString)
	vs.parseProbesToMapKName()
	vs.SetusedProbes()
	vs.compileFallbacks() //  fallback
}

// compileFallbacks  fallback
//
//	Nmap  AllProbes::compileFallbacks()
func (vs *VScan) compileFallbacks() {
	//  NULL
	var nullProbe *Probe
	if np, ok := vs.ProbesMapKName["NULL"]; ok {
		nullProbe = &np
		// NULL  fallback
		nullProbe.Fallbacks[0] = nullProbe
		vs.ProbesMapKName["NULL"] = *nullProbe
	}

	//  fallback
	for i := range vs.Probes {
		probe := &vs.Probes[i]
		idx := 0

		// fallbacks[0] =
		probe.Fallbacks[idx] = probe
		idx++

		if probe.Fallback == "" {
			//  fallback TCP  [, NULL]UDP  []
			if probe.Protocol == "tcp" && nullProbe != nil {
				probe.Fallbacks[idx] = nullProbe
			}
		} else {
			//  fallback
			fallbackNames := strings.Split(probe.Fallback, ",")
			for _, name := range fallbackNames {
				name = strings.TrimSpace(name)
				if name == "" {
					continue
				}
				if idx >= MaxFallbacks {
					break
				}
				if fbProbe, ok := vs.ProbesMapKName[name]; ok {
					probe.Fallbacks[idx] = &fbProbe
					idx++
				}
			}
			// TCP  NULL
			if probe.Protocol == "tcp" && nullProbe != nil && idx < MaxFallbacks {
				probe.Fallbacks[idx] = nullProbe
			}
		}
	}

	//  ProbesMapKName  Fallbacks
	for i := range vs.Probes {
		vs.ProbesMapKName[vs.Probes[i].Name] = vs.Probes[i]
	}
}

// InitializeGlobalVScan VScan
func InitializeGlobalVScan() {
	vscanOnce.Do(func() {
		globalVScan = VScan{}
		globalVScan.Init()

		//  NULL
		if nullProbe, ok := globalVScan.ProbesMapKName["NULL"]; ok {
			globalNull = &nullProbe
		}

		//  GenericLines
		if genericProbe, ok := globalVScan.ProbesMapKName["GenericLines"]; ok {
			globalCommon = &genericProbe
		}
	})
}

// GetGlobalVScan VScan
func GetGlobalVScan() *VScan {
	InitializeGlobalVScan() //
	return &globalVScan
}

// GetNullProbe NULL
func GetNullProbe() *Probe {
	InitializeGlobalVScan() //
	return globalNull
}

// GetCommonProbe
func GetCommonProbe() *Probe {
	InitializeGlobalVScan() //
	return globalCommon
}

func init() {
	InitializeGlobalVScan()
}
