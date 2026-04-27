package core

import (
	"bytes"
	"errors"
	"fmt"
	"net"
	"os/exec"
	"runtime"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/shadow1ng/fscan/common"
	"github.com/shadow1ng/fscan/common/i18n"
	"github.com/shadow1ng/fscan/common/output"
	"golang.org/x/net/icmp"
)

// pingForbiddenChars  -
var pingForbiddenChars = []string{";", "&", "|", "`", "$", "\\", "'", "%", "\"", "\n"}

// pingErrorKeywords ping
var pingErrorKeywords = []string{
	// Windows
	"TTL expired",
	"Destination host unreachable",
	"Destination net unreachable",
	"Request timed out",
	"General failure",
	"transmit failed",
	// Linux/macOS
	"Time to live exceeded",
	"100% packet loss",
	"Network is unreachable",
	"No route to host",
}

// CheckLive
//
//	ICMP/Ping  TCP
func CheckLive(hostslist []string, Ping bool, config *common.Config, state *common.State) []string {
	// WaitGroup
	var livewg sync.WaitGroup

	//
	aliveHosts := make([]string, 0, len(hostslist))
	var aliveHostsMu sync.Mutex // aliveHosts
	existHosts := make(map[string]struct{}, len(hostslist))

	//
	chanHosts := make(chan string, len(hostslist))

	//
	go handleAliveHosts(chanHosts, hostslist, Ping, &aliveHosts, &aliveHostsMu, existHosts, config, &livewg)

	// Ping
	if Ping {
		// ping
		RunPing(hostslist, chanHosts, &livewg)
	} else {
		probeWithICMP(hostslist, chanHosts, &aliveHosts, &aliveHostsMu, config, state, &livewg)
	}

	//
	livewg.Wait()
	close(chanHosts)

	// TCP  ICMP/Ping
	//  ICMP
	aliveHosts = tcpSupplementaryProbe(hostslist, aliveHosts, config)

	//
	printAliveStats(aliveHosts, hostslist)

	return aliveHosts
}

// tcpSupplementaryProbe TCP
//
//	ICMP <10% TCP
func tcpSupplementaryProbe(allHosts []string, aliveHosts []string, config *common.Config) []string {
	totalHosts := len(allHosts)
	if totalHosts == 0 {
		return aliveHosts
	}

	//  ICMP
	responseRate := float64(len(aliveHosts)) / float64(totalHosts)

	//
	if responseRate >= tcpProbeThreshold {
		return aliveHosts
	}

	//
	unrespondedHosts := getUnrespondedHosts(allHosts, aliveHosts)
	if len(unrespondedHosts) == 0 {
		return aliveHosts
	}

	//  TCP
	common.LogInfo(i18n.Tr("tcp_probe_low_icmp_rate", fmt.Sprintf("%.1f%%", responseRate*100), len(unrespondedHosts)))

	//  TCP
	tcpAliveHosts := runTcpProbeForHosts(unrespondedHosts, config)

	//
	if len(tcpAliveHosts) > 0 {
		aliveHosts = append(aliveHosts, tcpAliveHosts...)
		common.LogInfo(i18n.Tr("tcp_probe_found", len(tcpAliveHosts)))
	}

	return aliveHosts
}

// IsContain
func IsContain(items []string, item string) bool {
	for _, eachItem := range items {
		if eachItem == item {
			return true
		}
	}
	return false
}

func handleAliveHosts(chanHosts chan string, hostslist []string, isPing bool, aliveHosts *[]string, aliveHostsMu *sync.Mutex, existHosts map[string]struct{}, config *common.Config, livewg *sync.WaitGroup) {
	for ip := range chanHosts {
		if _, ok := existHosts[ip]; !ok && IsContain(hostslist, ip) {
			existHosts[ip] = struct{}{}

			// aliveHosts
			aliveHostsMu.Lock()
			*aliveHosts = append(*aliveHosts, ip)
			aliveHostsMu.Unlock()

			// Output
			protocol := "ICMP"
			if isPing {
				protocol = "PING"
			}

			result := &output.ScanResult{
				Time:   time.Now(),
				Type:   output.TypeHost,
				Target: ip,
				Status: "alive",
				Details: map[string]interface{}{
					"protocol": protocol,
				},
			}
			_ = common.SaveResult(result)

			//
			if !config.Output.Silent {
				common.LogInfo(i18n.Tr("host_alive", ip, protocol))
			}
		}
		livewg.Done()
	}
}

// probeWithICMP ICMP
func probeWithICMP(hostslist []string, chanHosts chan string, aliveHosts *[]string, aliveHostsMu *sync.Mutex, config *common.Config, state *common.State, livewg *sync.WaitGroup) {
	// ICMPPing
	// ICMP
	if shouldDisableICMP() {
		if !config.Output.Silent {
			common.LogInfo(i18n.GetText("proxy_mode_disable_icmp"))
		}
		RunPing(hostslist, chanHosts, livewg)
		return
	}

	// ICMP
	conn, err := icmp.ListenPacket("ip4:icmp", "0.0.0.0")
	if err == nil {
		RunIcmp1(hostslist, conn, chanHosts, aliveHosts, aliveHostsMu, config, state, livewg)
		return
	}

	common.LogError(i18n.Tr("icmp_listen_failed", err))
	common.LogInfo(i18n.GetText("trying_no_listen_icmp"))

	// ICMP
	conn2, err := net.DialTimeout("ip4:icmp", "127.0.0.1", 3*time.Second)
	if err == nil {
		defer func() { _ = conn2.Close() }()
		RunIcmp2(hostslist, chanHosts, config, state, livewg)
		return
	}

	common.LogError(i18n.Tr("icmp_connect_failed", err))
	common.LogError(i18n.GetText("insufficient_privileges"))
	common.LogInfo(i18n.GetText("switching_to_ping"))

	// ping
	RunPing(hostslist, chanHosts, livewg)
}

// shouldDisableICMP ICMP
func shouldDisableICMP() bool {
	// proxy
	//
	// false
	return false
}

// getOptimalTopCount
func getOptimalTopCount(totalHosts int) int {
	switch {
	case totalHosts > 50000: //
		return 20
	case totalHosts > 10000: //
		return 15
	case totalHosts > 1000: //
		return 10
	case totalHosts > 256: //
		return 5
	default:
		return 3
	}
}

// printAliveStats
func printAliveStats(aliveHosts []string, hostslist []string) {
	//
	topCount := getOptimalTopCount(len(hostslist))

	//  /16
	if len(hostslist) > 1000 {
		arrTop, arrLen := ArrayCountValueTop(aliveHosts, topCount, true)
		for i := 0; i < len(arrTop); i++ {
			common.LogInfo(i18n.Tr("segment_16_alive", arrTop[i], arrLen[i]))
		}
	}

	//  /24
	if len(hostslist) > 256 {
		arrTop, arrLen := ArrayCountValueTop(aliveHosts, topCount, false)
		for i := 0; i < len(arrTop); i++ {
			common.LogInfo(i18n.Tr("segment_24_alive", arrTop[i], arrLen[i]))
		}
	}
}

// ICMP
const (
	icmpCheckInterval   = 100 * time.Millisecond //  CPU
	icmpMinWaitTime     = 1 * time.Second        //
	icmpStableThreshold = 500 * time.Millisecond //
)

// waitAdaptive  ICMP
//
//   - (1s)
//   - " 500ms "
//     -
func waitAdaptive(hostslist []string, aliveHosts *[]string, aliveHostsMu *sync.Mutex) {
	totalHosts := len(hostslist)

	//
	maxWait := 6 * time.Second
	if totalHosts <= 256 {
		maxWait = 3 * time.Second
	}

	start := time.Now()
	lastAliveCount := 0
	lastChangeTime := start

	for {
		time.Sleep(icmpCheckInterval) //  CPU

		//
		aliveHostsMu.Lock()
		aliveCount := len(*aliveHosts)
		aliveHostsMu.Unlock()

		elapsed := time.Since(start)

		// 1
		if aliveCount >= totalHosts {
			common.LogDebug(fmt.Sprintf("[ICMP]  %v", elapsed.Round(time.Millisecond)))
			break
		}

		// 2
		if elapsed >= maxWait {
			common.LogDebug(fmt.Sprintf("[ICMP]  %v %d/%d", maxWait, aliveCount, totalHosts))
			break
		}

		// 3
		//  +
		if elapsed >= icmpMinWaitTime {
			if aliveCount > lastAliveCount {
				//
				lastChangeTime = time.Now()
				lastAliveCount = aliveCount
			} else if time.Since(lastChangeTime) >= icmpStableThreshold {
				//  500ms
				common.LogDebug(fmt.Sprintf("[ICMP]  %v %d/%d",
					elapsed.Round(time.Millisecond), aliveCount, totalHosts))
				break
			}
		} else {
			//
			if aliveCount > lastAliveCount {
				lastChangeTime = time.Now()
				lastAliveCount = aliveCount
			}
		}
	}
}

// RunIcmp1 ICMP()
func RunIcmp1(hostslist []string, conn *icmp.PacketConn, chanHosts chan string, aliveHosts *[]string, aliveHostsMu *sync.Mutex, config *common.Config, state *common.State, livewg *sync.WaitGroup) {
	// atomic.Bool
	var endflag atomic.Bool
	var listenerWg sync.WaitGroup

	//
	bloomFilter := NewBloomFilter(len(hostslist), 0.01)

	//
	listenerWg.Add(1)
	go func() {
		defer listenerWg.Done()
		defer func() {
			if r := recover(); r != nil {
				common.LogError(i18n.Tr("icmp_listener_panic", r))
			}
		}()

		for {
			if endflag.Load() {
				return
			}

			//
			_ = conn.SetReadDeadline(time.Now().Add(100 * time.Millisecond))

			// ICMP
			msg := make([]byte, 100)
			_, sourceIP, err := conn.ReadFrom(msg)

			if err != nil {
				//
				var netErr net.Error
				if errors.As(err, &netErr) && netErr.Timeout() {
					continue
				}
				return
			}

			if sourceIP != nil && !endflag.Load() {
				ipStr := sourceIP.String()

				// ICMP
				if bloomFilter.Contains(ipStr) {
					continue
				}
				bloomFilter.Add(ipStr)

				livewg.Add(1)
				select {
				case chanHosts <- ipStr:
					//
				default:
					// channel
					livewg.Done()
				}
			}
		}
	}()

	// ICMP
	limiter := state.GetICMPLimiter(config.Network.ICMPRate)
	for _, host := range hostslist {
		limiter.Wait(1) //
		dst, _ := net.ResolveIPAddr("ip", host)
		IcmpByte := makemsg(host)
		_, _ = conn.WriteTo(IcmpByte, dst)
	}

	//
	//
	//
	waitAdaptive(hostslist, aliveHosts, aliveHostsMu)

	endflag.Store(true)
	_ = conn.Close()
	listenerWg.Wait()
}

// RunIcmp2 ICMP()
func RunIcmp2(hostslist []string, chanHosts chan string, config *common.Config, state *common.State, livewg *sync.WaitGroup) {
	//
	num := 1000
	if len(hostslist) < num {
		num = len(hostslist)
	}

	var wg sync.WaitGroup
	limiter := make(chan struct{}, num)
	rateLimiter := state.GetICMPLimiter(config.Network.ICMPRate) //

	//
	for _, host := range hostslist {
		wg.Add(1)
		limiter <- struct{}{}

		go func(host string) {
			defer func() {
				<-limiter
				wg.Done()
			}()

			rateLimiter.Wait(1) //
			if icmpalive(host) {
				livewg.Add(1)
				select {
				case chanHosts <- host:
					//
				default:
					// channel
					livewg.Done()
				}
			}
		}(host)
	}

	wg.Wait()
	close(limiter)
}

// icmpalive ICMP
func icmpalive(host string) bool {
	startTime := time.Now()

	// ICMP
	conn, err := net.DialTimeout("ip4:icmp", host, 6*time.Second)
	if err != nil {
		return false
	}
	defer func() { _ = conn.Close() }()

	//
	if err := conn.SetDeadline(startTime.Add(6 * time.Second)); err != nil {
		return false
	}

	// ICMP
	msg := makemsg(host)
	if _, err := conn.Write(msg); err != nil {
		return false
	}

	// ICMP
	receive := make([]byte, 60)
	if _, err := conn.Read(receive); err != nil {
		return false
	}

	return true
}

// RunPing Ping
func RunPing(hostslist []string, chanHosts chan string, livewg *sync.WaitGroup) {
	var wg sync.WaitGroup
	// 50
	limiter := make(chan struct{}, 50)

	//
	for _, host := range hostslist {
		wg.Add(1)
		limiter <- struct{}{}

		go func(host string) {
			defer func() {
				<-limiter
				wg.Done()
			}()

			if ExecCommandPing(host) {
				livewg.Add(1)
				select {
				case chanHosts <- host:
					//
				default:
					// channel
					livewg.Done()
				}
			}
		}(host)
	}

	wg.Wait()
}

// containsPingError  ping
func containsPingError(output string) bool {
	outputLower := strings.ToLower(output)
	for _, keyword := range pingErrorKeywords {
		if strings.Contains(outputLower, strings.ToLower(keyword)) {
			return true
		}
	}
	return false
}

// ExecCommandPing Ping
func ExecCommandPing(ip string) bool {
	//
	for _, char := range pingForbiddenChars {
		if strings.Contains(ip, char) {
			return false
		}
	}

	var command *exec.Cmd
	// ping
	switch runtime.GOOS {
	case "windows":
		command = exec.Command("cmd", "/c", "ping -n 1 -w 1 "+ip+" && echo true || echo false")
	case "darwin":
		command = exec.Command("/bin/bash", "-c", "ping -c 1 -W 1 "+ip+" && echo true || echo false")
	default: // linux
		command = exec.Command("/bin/bash", "-c", "ping -c 1 -w 1 "+ip+" && echo true || echo false")
	}

	//
	var outinfo bytes.Buffer
	command.Stdout = &outinfo

	//
	if err := command.Start(); err != nil {
		return false
	}

	if err := command.Wait(); err != nil {
		return false
	}

	//
	output := outinfo.String()
	return strings.Contains(output, "true") && strings.Count(output, ip) > 2 && !containsPingError(output)
}

// makemsg ICMP echo
func makemsg(host string) []byte {
	msg := make([]byte, 40)

	//
	id0, id1 := genIdentifier(host)

	// ICMP
	msg[0] = 8                      // Type: Echo Request
	msg[1] = 0                      // Code: 0
	msg[2] = 0                      // Checksum()
	msg[3] = 0                      // Checksum()
	msg[4], msg[5] = id0, id1       // Identifier
	msg[6], msg[7] = genSequence(1) // Sequence Number

	//
	check := checkSum(msg[0:40])
	msg[2] = byte(check >> 8)  //
	msg[3] = byte(check & 255) //

	return msg
}

// checkSum ICMP
func checkSum(msg []byte) uint16 {
	sum := 0
	length := len(msg)

	// 16
	for i := 0; i < length-1; i += 2 {
		sum += int(msg[i])*256 + int(msg[i+1])
	}

	//
	if length%2 == 1 {
		sum += int(msg[length-1]) * 256
	}

	// 1616
	sum = (sum >> 16) + (sum & 0xffff)
	sum = sum + (sum >> 16)

	//
	return uint16(^sum)
}

// genSequence ICMP
func genSequence(v int16) (byte, byte) {
	ret1 := byte(v >> 8)  // 8
	ret2 := byte(v & 255) // 8
	return ret1, ret2
}

// genIdentifier
func genIdentifier(host string) (byte, byte) {
	if len(host) < 2 {
		return 0, 0
	}
	return host[0], host[1]
}

// ArrayCountValueTop IPTOP N
func ArrayCountValueTop(arrInit []string, length int, flag bool) (arrTop []string, arrLen []int) {
	if len(arrInit) == 0 {
		return
	}

	//
	segmentCounts := make(map[string]int, len(arrInit)/4)
	for _, ip := range arrInit {
		segments := strings.Split(ip, ".")
		if len(segments) != 4 {
			continue
		}

		// flagBC
		var segment string
		if flag {
			segment = fmt.Sprintf("%s.%s", segments[0], segments[1]) // B
		} else {
			segment = fmt.Sprintf("%s.%s.%s", segments[0], segments[1], segments[2]) // C
		}

		segmentCounts[segment]++
	}

	//
	sortMap := make(map[string]int)
	for k, v := range segmentCounts {
		sortMap[k] = v
	}

	// TOP N
	for i := 0; i < length && len(sortMap) > 0; i++ {
		maxSegment := ""
		maxCount := 0

		//
		for segment, count := range sortMap {
			if count > maxCount {
				maxCount = count
				maxSegment = segment
			}
		}

		//
		arrTop = append(arrTop, maxSegment)
		arrLen = append(arrLen, maxCount)

		// map
		delete(sortMap, maxSegment)
	}

	return
}

// =============================================================================
// TCP  -  ICMP
// =============================================================================

// tcpProbeCommonPorts TCP
var tcpProbeCommonPorts = []int{80, 443, 22, 445}

// tcpProbeTimeout TCP
const tcpProbeTimeout = 2 * time.Second

// tcpProbeThreshold TCP
//
//	ICMP  TCP
const tcpProbeThreshold = 0.1 // 10%

// tcpProbeAlive  TCP
func tcpProbeAlive(host string) bool {
	for _, port := range tcpProbeCommonPorts {
		addr := fmt.Sprintf("%s:%d", host, port)
		conn, err := common.WrapperTcpWithTimeout("tcp", addr, tcpProbeTimeout)
		if err == nil {
			_ = conn.Close()
			return true
		}
	}
	return false
}

// runTcpProbeForHosts  TCP
func runTcpProbeForHosts(hosts []string, config *common.Config) []string {
	if len(hosts) == 0 {
		return nil
	}

	var wg sync.WaitGroup
	var mu sync.Mutex
	aliveHosts := make([]string, 0)

	//
	concurrency := 50
	if len(hosts) < concurrency {
		concurrency = len(hosts)
	}
	limiter := make(chan struct{}, concurrency)

	for _, host := range hosts {
		wg.Add(1)
		limiter <- struct{}{}

		go func(h string) {
			defer func() {
				<-limiter
				wg.Done()
			}()

			if tcpProbeAlive(h) {
				mu.Lock()
				aliveHosts = append(aliveHosts, h)
				mu.Unlock()

				//
				result := &output.ScanResult{
					Time:   time.Now(),
					Type:   output.TypeHost,
					Target: h,
					Status: "alive",
					Details: map[string]interface{}{
						"protocol": "TCP",
					},
				}
				_ = common.SaveResult(result)

				if !config.Output.Silent {
					common.LogInfo(i18n.Tr("host_alive", h, "TCP"))
				}
			}
		}(host)
	}

	wg.Wait()
	return aliveHosts
}

// getUnrespondedHosts
func getUnrespondedHosts(allHosts []string, aliveHosts []string) []string {
	aliveSet := make(map[string]struct{}, len(aliveHosts))
	for _, h := range aliveHosts {
		aliveSet[h] = struct{}{}
	}

	unresponded := make([]string, 0, len(allHosts)-len(aliveHosts))
	for _, h := range allHosts {
		if _, alive := aliveSet[h]; !alive {
			unresponded = append(unresponded, h)
		}
	}
	return unresponded
}
