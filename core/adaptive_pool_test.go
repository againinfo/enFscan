package core

/*
adaptive_pool_test.go - AdaptivePool


1.  - goroutine
2.  -
3.  -
4.  - minSize/maxSize


- getter
- ants
*/

import (
	"testing"
	"time"

	"github.com/shadow1ng/fscan/common"
)

// =============================================================================
// 1
// =============================================================================

// TestAdaptivePool_DowngradeOnHighExhaustion
//
//	> 10%
func TestAdaptivePool_DowngradeOnHighExhaustion(t *testing.T) {
	state := common.NewState()

	pool, err := NewAdaptivePool(100, func(interface{}) {}, state)
	if err != nil {
		t.Fatalf(": %v", err)
	}
	defer pool.Release()

	initialCap := pool.Cap()

	// 20%
	// 100
	for i := 0; i < 200; i++ {
		state.IncrementPacketCount()
		if i < 40 { // 4020%
			state.IncrementResourceExhaustedCount()
		}
	}

	// maybeAdjust
	for i := 0; i < 20; i++ {
		_ = pool.Invoke(nil)
		time.Sleep(time.Millisecond * 10) //
	}

	//
	time.Sleep(time.Millisecond * 50)

	finalCap := pool.Cap()

	//
	if finalCap >= initialCap {
		t.Errorf(":  %d,  %d", initialCap, finalCap)
	}

	// minSize
	minSize := initialCap / 4
	if minSize < 10 {
		minSize = 10
	}
	if finalCap < minSize {
		t.Errorf("minSize: %d < %d", finalCap, minSize)
	}

	t.Logf(": %d -> %d (min=%d)", initialCap, finalCap, minSize)
}

// =============================================================================
// 3
// =============================================================================

// TestAdaptivePool_NoRecoveryOnLowExhaustion
func TestAdaptivePool_NoRecoveryOnLowExhaustion(t *testing.T) {
	state := common.NewState()

	pool, err := NewAdaptivePool(50, func(interface{}) {}, state)
	if err != nil {
		t.Fatalf(": %v", err)
	}
	defer pool.Release()

	// minSize
	for i := 0; i < 500; i++ {
		state.IncrementPacketCount()
		state.IncrementResourceExhaustedCount() // 100%
	}

	for i := 0; i < 20; i++ {
		_ = pool.Invoke(nil)
	}
	time.Sleep(time.Millisecond * 50)

	reducedCap := pool.Cap()

	// 1%
	for i := 0; i < 500; i++ {
		state.IncrementPacketCount()
		if i%100 == 0 { // 51%
			state.IncrementResourceExhaustedCount()
		}
	}

	for i := 0; i < 20; i++ {
		_ = pool.Invoke(nil)
	}
	time.Sleep(time.Millisecond * 50)

	finalCap := pool.Cap()

	//
	//
	if finalCap > reducedCap+5 {
		t.Logf(": %d -> %d", reducedCap, finalCap)
	}
}

// =============================================================================
// 4
// =============================================================================

// TestAdaptivePool_MinSizeBoundary minSize
func TestAdaptivePool_MinSizeBoundary(t *testing.T) {
	state := common.NewState()

	// minSize10
	pool, err := NewAdaptivePool(40, func(interface{}) {}, state)
	if err != nil {
		t.Fatalf(": %v", err)
	}
	defer pool.Release()

	// 100%
	for i := 0; i < 1000; i++ {
		state.IncrementPacketCount()
		state.IncrementResourceExhaustedCount()
	}

	//
	for i := 0; i < 50; i++ {
		_ = pool.Invoke(nil)
		time.Sleep(time.Millisecond)
	}

	finalCap := pool.Cap()

	// 10
	if finalCap < 10 {
		t.Errorf(" < 10: %d", finalCap)
	}

	t.Logf(": cap=%d", finalCap)
}

// =============================================================================
// 5
// =============================================================================

// TestAdaptivePool_NotEnoughSamples
func TestAdaptivePool_NotEnoughSamples(t *testing.T) {
	state := common.NewState()

	pool, err := NewAdaptivePool(100, func(interface{}) {}, state)
	if err != nil {
		t.Fatalf(": %v", err)
	}
	defer pool.Release()

	initialCap := pool.Cap()

	// <100
	for i := 0; i < 50; i++ {
		state.IncrementPacketCount()
		state.IncrementResourceExhaustedCount() // 100%
	}

	//
	for i := 0; i < 10; i++ {
		_ = pool.Invoke(nil)
	}
	time.Sleep(time.Millisecond * 50)

	finalCap := pool.Cap()

	//
	if finalCap != initialCap {
		t.Errorf(": %d -> %d", initialCap, finalCap)
	}
}

// =============================================================================
//
// =============================================================================

// TestAdaptivePool_Wait Wait
func TestAdaptivePool_Wait(t *testing.T) {
	state := common.NewState()

	pool, err := NewAdaptivePool(10, func(interface{}) {
		time.Sleep(time.Millisecond * 50)
	}, state)
	if err != nil {
		t.Fatalf(": %v", err)
	}
	defer pool.Release()

	//
	for i := 0; i < 20; i++ {
		_ = pool.Invoke(nil)
	}

	// Wait
	start := time.Now()
	pool.Wait()
	duration := time.Since(start)

	// 2050ms10100ms
	if duration < 80*time.Millisecond {
		t.Logf("Wait: %v", duration)
	}
	if duration > 200*time.Millisecond {
		t.Errorf("Wait: %v", duration)
	}

	t.Logf("Wait: %v", duration)
}
