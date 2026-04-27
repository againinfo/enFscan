package core

import (
	"fmt"
	"sync"
	"sync/atomic"
	"time"

	"github.com/panjf2000/ants/v2"
	"github.com/shadow1ng/fscan/common"
)

// AdaptivePool
//
//	ants.PoolWithFunc
type AdaptivePool struct {
	pool  *ants.PoolWithFunc
	state *common.State

	initialSize int
	minSize     int
	maxSize     int
	currentSize int32 //

	//
	checkInterval      time.Duration
	lastCheck          time.Time
	lastExhaustedCount int64
	lastPacketCount    int64

	//
	exhaustedThreshold float64 //
	recoveryThreshold  float64 //

	mu sync.Mutex
}

// NewAdaptivePool
func NewAdaptivePool(size int, fn func(interface{}), state *common.State) (*AdaptivePool, error) {
	//  WithPreAlloc(true)
	pool, err := ants.NewPoolWithFunc(size, fn)
	if err != nil {
		return nil, err
	}

	minSize := size / 4
	if minSize < 10 {
		minSize = 10
	}

	return &AdaptivePool{
		pool:               pool,
		state:              state,
		initialSize:        size,
		minSize:            minSize,
		maxSize:            size,
		currentSize:        int32(size),
		checkInterval:      time.Second,
		exhaustedThreshold: 0.10, // 10%
		recoveryThreshold:  0.02, // 2%
	}, nil
}

// Invoke
func (ap *AdaptivePool) Invoke(task interface{}) error {
	ap.maybeAdjust()
	return ap.pool.Invoke(task)
}

// maybeAdjust
func (ap *AdaptivePool) maybeAdjust() {
	now := time.Now()

	ap.mu.Lock()
	if now.Sub(ap.lastCheck) < ap.checkInterval {
		ap.mu.Unlock()
		return
	}
	ap.lastCheck = now

	//
	currentExhausted := ap.state.GetResourceExhaustedCount()
	currentPackets := ap.state.GetPacketCount()

	//
	deltaExhausted := currentExhausted - ap.lastExhaustedCount
	deltaPackets := currentPackets - ap.lastPacketCount

	ap.lastExhaustedCount = currentExhausted
	ap.lastPacketCount = currentPackets
	ap.mu.Unlock()

	//
	if deltaPackets < 100 {
		return
	}

	rate := float64(deltaExhausted) / float64(deltaPackets)
	currentSize := int(atomic.LoadInt32(&ap.currentSize))

	if rate > ap.exhaustedThreshold && currentSize > ap.minSize {
		//  20%
		newSize := int(float64(currentSize) * 0.8)
		if newSize < ap.minSize {
			newSize = ap.minSize
		}
		ap.tune(newSize)
		common.LogInfo(fmt.Sprintf("[AdaptivePool]  %.1f%%,  %d -> %d", rate*100, currentSize, newSize))
	} else if rate < ap.recoveryThreshold && currentSize < ap.maxSize {
		//  10%
		newSize := int(float64(currentSize) * 1.1)
		if newSize > ap.maxSize {
			newSize = ap.maxSize
		}
		if newSize > currentSize {
			ap.tune(newSize)
		}
	}
}

// tune
func (ap *AdaptivePool) tune(newSize int) {
	ap.pool.Tune(newSize)
	atomic.StoreInt32(&ap.currentSize, int32(newSize))
}

// Running  goroutine
func (ap *AdaptivePool) Running() int {
	return ap.pool.Running()
}

// Cap
func (ap *AdaptivePool) Cap() int {
	return int(atomic.LoadInt32(&ap.currentSize))
}

// Release
func (ap *AdaptivePool) Release() {
	ap.pool.Release()
}

// Wait
func (ap *AdaptivePool) Wait() {
	// ants  Wait Running() == 0
	for ap.pool.Running() > 0 {
		time.Sleep(10 * time.Millisecond)
	}
}
