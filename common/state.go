package common

import (
	"encoding/json"
	"sync"
	"sync/atomic"
	"time"

	"github.com/juju/ratelimit"
)

/*
state.go -



*/

// =============================================================================
// State -
// =============================================================================

// State  -
type State struct {
	//  -
	packetCount            int64
	tcpPacketCount         int64
	tcpSuccessPacketCount  int64
	tcpFailedPacketCount   int64
	udpPacketCount         int64
	httpPacketCount        int64
	resourceExhaustedCount int64

	//
	end int64
	num int64

	//
	startTime time.Time

	//
	outputMutex sync.Mutex

	//  -
	icmpLimiter    *ratelimit.Bucket // ICMP
	packetLimiter  *ratelimit.Bucket //
	icmpInitOnce   sync.Once
	packetInitOnce sync.Once

	//
	urls      []string
	hostPorts []string
	urlsMu    sync.RWMutex

	// Shell
	forwardShellActive int32 // int32
	reverseShellActive int32
	socks5ProxyActive  int32
}

// NewState
func NewState() *State {
	return &State{
		startTime: time.Now(),
	}
}

// =============================================================================
//  -
// =============================================================================

// IncrementPacketCount
func (s *State) IncrementPacketCount() int64 {
	return atomic.AddInt64(&s.packetCount, 1)
}

// IncrementTCPSuccessPacketCount TCP
func (s *State) IncrementTCPSuccessPacketCount() int64 {
	atomic.AddInt64(&s.tcpSuccessPacketCount, 1)
	atomic.AddInt64(&s.tcpPacketCount, 1)
	return atomic.AddInt64(&s.packetCount, 1)
}

// IncrementTCPFailedPacketCount TCP
func (s *State) IncrementTCPFailedPacketCount() int64 {
	atomic.AddInt64(&s.tcpFailedPacketCount, 1)
	atomic.AddInt64(&s.tcpPacketCount, 1)
	return atomic.AddInt64(&s.packetCount, 1)
}

// IncrementUDPPacketCount UDP
func (s *State) IncrementUDPPacketCount() int64 {
	atomic.AddInt64(&s.udpPacketCount, 1)
	return atomic.AddInt64(&s.packetCount, 1)
}

// IncrementHTTPPacketCount HTTP
func (s *State) IncrementHTTPPacketCount() int64 {
	atomic.AddInt64(&s.httpPacketCount, 1)
	return atomic.AddInt64(&s.packetCount, 1)
}

// IncrementResourceExhaustedCount
func (s *State) IncrementResourceExhaustedCount() {
	atomic.AddInt64(&s.resourceExhaustedCount, 1)
}

// =============================================================================
//  -
// =============================================================================

// GetPacketCount
func (s *State) GetPacketCount() int64 {
	return atomic.LoadInt64(&s.packetCount)
}

// GetTCPPacketCount TCP
func (s *State) GetTCPPacketCount() int64 {
	return atomic.LoadInt64(&s.tcpPacketCount)
}

// GetTCPSuccessPacketCount TCP
func (s *State) GetTCPSuccessPacketCount() int64 {
	return atomic.LoadInt64(&s.tcpSuccessPacketCount)
}

// GetTCPFailedPacketCount TCP
func (s *State) GetTCPFailedPacketCount() int64 {
	return atomic.LoadInt64(&s.tcpFailedPacketCount)
}

// GetUDPPacketCount UDP
func (s *State) GetUDPPacketCount() int64 {
	return atomic.LoadInt64(&s.udpPacketCount)
}

// GetHTTPPacketCount HTTP
func (s *State) GetHTTPPacketCount() int64 {
	return atomic.LoadInt64(&s.httpPacketCount)
}

// GetResourceExhaustedCount
func (s *State) GetResourceExhaustedCount() int64 {
	return atomic.LoadInt64(&s.resourceExhaustedCount)
}

// ResetPacketCounters
func (s *State) ResetPacketCounters() {
	atomic.StoreInt64(&s.packetCount, 0)
	atomic.StoreInt64(&s.tcpPacketCount, 0)
	atomic.StoreInt64(&s.tcpSuccessPacketCount, 0)
	atomic.StoreInt64(&s.tcpFailedPacketCount, 0)
	atomic.StoreInt64(&s.udpPacketCount, 0)
	atomic.StoreInt64(&s.httpPacketCount, 0)
	atomic.StoreInt64(&s.resourceExhaustedCount, 0)
}

// =============================================================================
//
// =============================================================================

// GetEnd
func (s *State) GetEnd() int64 {
	return atomic.LoadInt64(&s.end)
}

// GetNum
func (s *State) GetNum() int64 {
	return atomic.LoadInt64(&s.num)
}

// IncrementEnd
func (s *State) IncrementEnd() int64 {
	return atomic.AddInt64(&s.end, 1)
}

// IncrementNum
func (s *State) IncrementNum() int64 {
	return atomic.AddInt64(&s.num, 1)
}

// SetEnd
func (s *State) SetEnd(val int64) {
	atomic.StoreInt64(&s.end, val)
}

// SetNum
func (s *State) SetNum(val int64) {
	atomic.StoreInt64(&s.num, val)
}

// =============================================================================
//
// =============================================================================

// GetStartTime
func (s *State) GetStartTime() time.Time {
	return s.startTime
}

// =============================================================================
//
// =============================================================================

// LockOutput
func (s *State) LockOutput() {
	s.outputMutex.Lock()
}

// UnlockOutput
func (s *State) UnlockOutput() {
	s.outputMutex.Unlock()
}

// GetOutputMutex
func (s *State) GetOutputMutex() *sync.Mutex {
	return &s.outputMutex
}

// =============================================================================
// ICMP
// =============================================================================

// GetICMPLimiter  ICMP
func (s *State) GetICMPLimiter(icmpRate float64) *ratelimit.Bucket {
	s.icmpInitOnce.Do(func() {
		const (
			maxRate    = 1.0 * 1024 * 1024 // 1MB/s
			packetSize = 70                // ICMP
		)

		adjustedRate := maxRate * icmpRate
		packetsPerSecond := adjustedRate / float64(packetSize)
		if packetsPerSecond < 1 {
			packetsPerSecond = 1
		}

		bucketLimit := int64(packetsPerSecond)

		packetTime := time.Second / time.Duration(packetsPerSecond)

		s.icmpLimiter = ratelimit.NewBucketWithQuantum(
			packetTime,
			bucketLimit,
			int64(1),
		)
	})
	return s.icmpLimiter
}

// =============================================================================
//
// =============================================================================

// PerfStatsData
type PerfStatsData struct {
	TotalPackets      int64   `json:"total_packets"`
	TCPPackets        int64   `json:"tcp_packets"`
	TCPSuccess        int64   `json:"tcp_success"`
	TCPFailed         int64   `json:"tcp_failed"`
	UDPPackets        int64   `json:"udp_packets"`
	HTTPPackets       int64   `json:"http_packets"`
	ResourceExhausted int64   `json:"resource_exhausted"`
	ScanDurationMs    int64   `json:"scan_duration_ms"`
	PacketsPerSecond  float64 `json:"packets_per_second"`
	SuccessRate       float64 `json:"success_rate"`
	TargetsScanned    int64   `json:"targets_scanned"`
}

// GetPerfStats
func (s *State) GetPerfStats() PerfStatsData {
	duration := time.Since(s.startTime)
	durationMs := duration.Milliseconds()
	totalPackets := atomic.LoadInt64(&s.packetCount)
	tcpSuccess := atomic.LoadInt64(&s.tcpSuccessPacketCount)
	tcpFailed := atomic.LoadInt64(&s.tcpFailedPacketCount)
	tcpTotal := atomic.LoadInt64(&s.tcpPacketCount)

	var pps float64
	if durationMs > 0 {
		pps = float64(totalPackets) / (float64(durationMs) / 1000.0)
	}

	var successRate float64
	if tcpTotal > 0 {
		successRate = float64(tcpSuccess) / float64(tcpTotal) * 100.0
	}

	return PerfStatsData{
		TotalPackets:      totalPackets,
		TCPPackets:        tcpTotal,
		TCPSuccess:        tcpSuccess,
		TCPFailed:         tcpFailed,
		UDPPackets:        atomic.LoadInt64(&s.udpPacketCount),
		HTTPPackets:       atomic.LoadInt64(&s.httpPacketCount),
		ResourceExhausted: atomic.LoadInt64(&s.resourceExhaustedCount),
		ScanDurationMs:    durationMs,
		PacketsPerSecond:  pps,
		SuccessRate:       successRate,
		TargetsScanned:    atomic.LoadInt64(&s.num),
	}
}

// GetPerfStatsJSON  JSON
func (s *State) GetPerfStatsJSON() string {
	stats := s.GetPerfStats()
	data, err := json.Marshal(stats)
	if err != nil {
		return "{}"
	}
	return string(data)
}

// =============================================================================
//
// =============================================================================

// GetURLs URL
func (s *State) GetURLs() []string {
	s.urlsMu.RLock()
	defer s.urlsMu.RUnlock()
	return s.urls
}

// SetURLs URL
func (s *State) SetURLs(urls []string) {
	s.urlsMu.Lock()
	defer s.urlsMu.Unlock()
	s.urls = urls
}

// GetHostPorts
func (s *State) GetHostPorts() []string {
	s.urlsMu.RLock()
	defer s.urlsMu.RUnlock()
	return s.hostPorts
}

// SetHostPorts
func (s *State) SetHostPorts(hostPorts []string) {
	s.urlsMu.Lock()
	defer s.urlsMu.Unlock()
	s.hostPorts = hostPorts
}

// ClearHostPorts
func (s *State) ClearHostPorts() {
	s.urlsMu.Lock()
	defer s.urlsMu.Unlock()
	s.hostPorts = nil
}

// =============================================================================
// Shell
// =============================================================================

// IsForwardShellActive Shell
func (s *State) IsForwardShellActive() bool {
	return atomic.LoadInt32(&s.forwardShellActive) == 1
}

// SetForwardShellActive Shell
func (s *State) SetForwardShellActive(active bool) {
	if active {
		atomic.StoreInt32(&s.forwardShellActive, 1)
	} else {
		atomic.StoreInt32(&s.forwardShellActive, 0)
	}
}

// IsReverseShellActive Shell
func (s *State) IsReverseShellActive() bool {
	return atomic.LoadInt32(&s.reverseShellActive) == 1
}

// SetReverseShellActive Shell
func (s *State) SetReverseShellActive(active bool) {
	if active {
		atomic.StoreInt32(&s.reverseShellActive, 1)
	} else {
		atomic.StoreInt32(&s.reverseShellActive, 0)
	}
}

// IsSocks5ProxyActive SOCKS5
func (s *State) IsSocks5ProxyActive() bool {
	return atomic.LoadInt32(&s.socks5ProxyActive) == 1
}

// SetSocks5ProxyActive SOCKS5
func (s *State) SetSocks5ProxyActive(active bool) {
	if active {
		atomic.StoreInt32(&s.socks5ProxyActive, 1)
	} else {
		atomic.StoreInt32(&s.socks5ProxyActive, 0)
	}
}

// =============================================================================
//  -
// =============================================================================

// GetPacketLimiter
// rateLimit:
func (s *State) GetPacketLimiter(rateLimit int64) *ratelimit.Bucket {
	s.packetInitOnce.Do(func() {
		if rateLimit <= 0 {
			return
		}

		//
		packetsPerSecond := float64(rateLimit) / 60.0
		if packetsPerSecond < 1 {
			packetsPerSecond = 1
		}

		//
		fillInterval := time.Second / time.Duration(packetsPerSecond)

		// 2
		bucketCapacity := int64(packetsPerSecond * 2)
		if bucketCapacity < 1 {
			bucketCapacity = 1
		}

		s.packetLimiter = ratelimit.NewBucketWithQuantum(
			fillInterval,
			bucketCapacity,
			1,
		)
	})
	return s.packetLimiter
}

// CheckAndIncrementPacketRate
// : (, )
// ICMP
func (s *State) CheckAndIncrementPacketRate(rateLimit int64) (bool, error) {
	if rateLimit <= 0 {
		return true, nil
	}

	limiter := s.GetPacketLimiter(rateLimit)
	if limiter == nil {
		return true, nil
	}

	//
	if limiter.TakeAvailable(1) < 1 {
		return false, &PacketLimitError{
			Sentinel: ErrPacketRateLimited,
			Limit:    rateLimit,
		}
	}

	return true, nil
}
