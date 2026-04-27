//go:build debug
// +build debug

package debug

import (
	"fmt"
	"os"
	"runtime"
	"runtime/pprof"
	"runtime/trace"
)

var (
	cpuProfile   *os.File
	traceFile    *os.File
	profilesPath = "./profiles"
)

func Start() {
	if err := os.MkdirAll(profilesPath, 0755); err != nil {
		fmt.Printf("[DEBUG]  profiles : %v\n", err)
		return
	}

	var err error
	cpuProfile, err = os.Create(profilesPath + "/cpu.prof")
	if err != nil {
		fmt.Printf("[DEBUG]  CPU profile : %v\n", err)
	} else {
		if err := pprof.StartCPUProfile(cpuProfile); err != nil {
			fmt.Printf("[DEBUG]  CPU profile : %v\n", err)
			cpuProfile.Close()
			cpuProfile = nil
		} else {
			fmt.Printf("[DEBUG] CPU profiling  -> %s/cpu.prof\n", profilesPath)
		}
	}

	traceFile, err = os.Create(profilesPath + "/trace.out")
	if err != nil {
		fmt.Printf("[DEBUG]  trace : %v\n", err)
	} else {
		if err := trace.Start(traceFile); err != nil {
			fmt.Printf("[DEBUG]  trace : %v\n", err)
			traceFile.Close()
			traceFile = nil
		} else {
			fmt.Printf("[DEBUG] Execution trace  -> %s/trace.out\n", profilesPath)
		}
	}

	fmt.Printf("[DEBUG]  %s/\n", profilesPath)
}

func Stop() {
	if cpuProfile != nil {
		pprof.StopCPUProfile()
		cpuProfile.Close()
		fmt.Printf("[DEBUG] CPU profile \n")
	}

	if traceFile != nil {
		trace.Stop()
		traceFile.Close()
		fmt.Printf("[DEBUG] Trace \n")
	}

	memProfile, err := os.Create(profilesPath + "/mem.prof")
	if err != nil {
		fmt.Printf("[DEBUG]  profile : %v\n", err)
	} else {
		runtime.GC()
		if err := pprof.WriteHeapProfile(memProfile); err != nil {
			fmt.Printf("[DEBUG]  profile : %v\n", err)
		} else {
			fmt.Printf("[DEBUG]  profile  -> %s/mem.prof\n", profilesPath)
		}
		memProfile.Close()
	}

	goroutineProfile, err := os.Create(profilesPath + "/goroutine.prof")
	if err != nil {
		fmt.Printf("[DEBUG]  goroutine profile : %v\n", err)
	} else {
		if err := pprof.Lookup("goroutine").WriteTo(goroutineProfile, 0); err != nil {
			fmt.Printf("[DEBUG]  goroutine profile : %v\n", err)
		} else {
			fmt.Printf("[DEBUG] Goroutine profile  -> %s/goroutine.prof\n", profilesPath)
		}
		goroutineProfile.Close()
	}

	fmt.Printf("\n[DEBUG]  %s/\n", profilesPath)
	fmt.Printf("[DEBUG] :\n")
	fmt.Printf("  CPU :      go tool pprof -http=:8081 %s/cpu.prof\n", profilesPath)
	fmt.Printf("  :      go tool pprof -http=:8081 %s/mem.prof\n", profilesPath)
	fmt.Printf("  :        go tool pprof -http=:8081 %s/goroutine.prof\n", profilesPath)
	fmt.Printf("  :      go tool trace %s/trace.out\n", profilesPath)
}
