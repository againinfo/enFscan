package core

import (
	"errors"
	"fmt"
	"io"
	"net"
	"strings"
	"sync"
	"time"

	"github.com/shadow1ng/fscan/common"
	"github.com/shadow1ng/fscan/core/portfinger"
)

const (
	defaultTotalWaitMS = 6000 // Nmap
	defaultIntensity   = 7    //  (1-9)
)

// sslSecondProbes SSL
var sslSecondProbes = []string{"TerminalServerCookie", "TerminalServer"}

// Probe PortFinger -
type (
	Probe = portfinger.Probe
	// Match PortFinger
	Match = portfinger.Match
)

// PortFinger -
var (
	v           = portfinger.GetGlobalVScan()
	null        = portfinger.GetNullProbe()
	commonProbe = portfinger.GetCommonProbe()
	DecodeData  = portfinger.DecodeData
)

// readBufPool  2KB  GC
var readBufPool = sync.Pool{
	New: func() interface{} {
		buf := make([]byte, 2*1024)
		return &buf
	},
}

// ServiceInfo
type ServiceInfo struct {
	Name    string            // , httpssh
	Banner  string            //
	Version string            //
	Extras  map[string]string // ,
}

// Result
type Result struct {
	Service Service           //
	Banner  string            //
	Extras  map[string]string //
	Send    []byte            //
	Recv    []byte            //
}

// Service
type Service struct {
	Name   string            //
	Extras map[string]string //
}

// Info
type Info struct {
	Address       string         // IP
	Port          int            //
	Conn          net.Conn       //
	Result        Result         //
	Found         bool           //
	config        *common.Config //
	readTimeoutMS int            //
}

// SmartPortInfoScanner nmap
type SmartPortInfoScanner struct {
	Address string
	Port    int
	Conn    net.Conn
	Timeout time.Duration
	info    *Info
	config  *common.Config //
}

// PortFinger.go

// NewSmartPortInfoScanner
func NewSmartPortInfoScanner(addr string, port int, conn net.Conn, timeout time.Duration, config *common.Config) *SmartPortInfoScanner {
	return &SmartPortInfoScanner{
		Address: addr,
		Port:    port,
		Conn:    conn,
		Timeout: timeout,
		config:  config,
		info: &Info{
			Address: addr,
			Port:    port,
			Conn:    conn,
			config:  config,
			Result: Result{
				Service: Service{},
			},
		},
	}
}

// Close Scanner
func (s *SmartPortInfoScanner) Close() {
	if s.info != nil && s.info.Conn != nil {
		_ = s.info.Conn.Close()
		s.info.Conn = nil
	}
}

// SmartIdentify Banner +
// : (, )
// TCP
func (s *SmartPortInfoScanner) SmartIdentify() (*ServiceInfo, error) {
	// Banner
	_, _ = s.tryInitialBanner()

	// Banner
	if s.info.Found {
		serviceInfo := s.buildServiceInfo()
		// SSL
		serviceInfo = s.performSSLSecondStage(serviceInfo)
		return serviceInfo, nil
	}

	//
	s.smartProbeStrategy()

	//
	serviceInfo := s.buildServiceInfo()

	// SSL
	serviceInfo = s.performSSLSecondStage(serviceInfo)

	return serviceInfo, nil
}

// tryInitialBanner Banner
// : (, )
func (s *SmartPortInfoScanner) tryInitialBanner() ([]byte, error) {
	//
	response, err := s.info.Read()
	if err != nil {
		return nil, err
	}

	if len(response) > 0 {
		// nmapBanner
		_ = s.info.tryProbes(response, []*Probe{null, commonProbe})
	}

	return response, nil
}

// smartProbeStrategy
//
//	nmap-service-probes.txt  ports  rarity
func (s *SmartPortInfoScanner) smartProbeStrategy() {
	usedProbes := make(map[string]struct{})

	// 1 Probe.Ports Rarity
	//  intensity
	portProbes := v.GetProbesForPort(s.Port)
	if len(portProbes) > 0 {
		if s.tryProbeList(portProbes, usedProbes) {
			return
		}
	}

	// 2 SSL  Probe.SSLPorts
	sslProbes := v.GetSSLProbesForPort(s.Port)
	if len(sslProbes) > 0 {
		if s.tryProbeList(sslProbes, usedProbes) {
			return
		}
	}

	// 3 Rarity  intensity
	allProbes := v.GetAllProbesSortedByRarity()
	allProbes = portfinger.FilterProbesByIntensity(allProbes, defaultIntensity)
	//
	maxFallback := 5
	if len(allProbes) > maxFallback {
		allProbes = allProbes[:maxFallback]
	}
	s.tryProbeList(allProbes, usedProbes)

	//
	if s.info.Result.Service.Name == "" {
		s.info.Result.Service.Name = "unknown"
	}
}

// tryProbeList
//
//	Probe.TotalWaitMS  NULL
func (s *SmartPortInfoScanner) tryProbeList(probes []*Probe, usedProbes map[string]struct{}) bool {
	for _, probe := range probes {
		if _, used := usedProbes[probe.Name]; used {
			continue
		}
		usedProbes[probe.Name] = struct{}{}

		probeData, err := DecodeData(probe.Data)
		if err != nil {
			continue
		}

		//  TotalWaitMS
		waitMS := probe.TotalWaitMS
		if waitMS <= 0 {
			waitMS = defaultTotalWaitMS
		}
		s.info.setReadTimeout(waitMS)

		response := s.info.Connect(probeData)
		if len(response) == 0 {
			//  EOF
			s.reconnectIfNeeded()
			continue
		}

		// GetInfo  fallback  NULL
		s.info.GetInfo(response, probe)
		if s.info.Found {
			return true
		}
	}

	return false
}

// reconnectIfNeeded
func (s *SmartPortInfoScanner) reconnectIfNeeded() {
	//
	if s.info.Conn != nil {
		_ = s.info.Conn.Close()
		s.info.Conn = nil
		s.Conn = nil
	}

	//
	newConn, err := common.WrapperTcpWithTimeout("tcp", fmt.Sprintf("%s:%d", s.Address, s.Port), s.Timeout)
	if err != nil {
		return
	}

	s.info.Conn = newConn
	s.Conn = newConn
}

// performSSLSecondStage  SSL
//
//	gonmap ssl → ssl-specific probes → https
func (s *SmartPortInfoScanner) performSSLSecondStage(serviceInfo *ServiceInfo) *ServiceInfo {
	if serviceInfo.Name != "ssl" {
		// SSL
		return serviceInfo
	}
	// SSL  RDP
	for _, probeName := range sslSecondProbes {
		probe, exists := v.ProbesMapKName[probeName]
		if !exists {
			continue
		}

		probeData, err := DecodeData(probe.Data)
		if err != nil || len(probeData) == 0 {
			continue
		}
		response := s.info.Connect(probeData)
		if len(response) == 0 {
			continue
		}

		//
		s.info.GetInfo(response, &probe)
		if s.info.Found && s.info.Result.Service.Name != "ssl" {
			return s.buildServiceInfo()
		}
	}

	//  HTTPS TLS  HTTP GET
	if serviceInfo.Name == "ssl" {
		newServiceInfo := s.tryHTTPSProbe()
		if newServiceInfo != nil {
			return newServiceInfo
		}
	}

	return serviceInfo
}

// tryHTTPSProbe  HTTPS
func (s *SmartPortInfoScanner) tryHTTPSProbe() *ServiceInfo {
	//  GetRequest
	probe, exists := v.ProbesMapKName["GetRequest"]
	if !exists {
		return nil
	}

	probeData, err := DecodeData(probe.Data)
	if err != nil || len(probeData) == 0 {
		return nil
	}
	response := s.info.Connect(probeData)
	if len(response) == 0 {
		return nil
	}

	//
	s.info.GetInfo(response, &probe)
	if s.info.Found {
		serviceInfo := s.buildServiceInfo()
		//  http → https
		if serviceInfo.Name == "http" {
			serviceInfo.Name = "https"
		}
		return serviceInfo
	}

	return nil
}

// buildServiceInfo ServiceInfo
func (s *SmartPortInfoScanner) buildServiceInfo() *ServiceInfo {
	result := &s.info.Result

	serviceInfo := &ServiceInfo{
		Name:    result.Service.Name,
		Banner:  result.Banner,
		Version: result.Service.Extras["version"],
		Extras:  make(map[string]string),
	}

	//
	for k, v := range result.Service.Extras {
		serviceInfo.Extras[k] = v
	}
	return serviceInfo
}

// tryProbes
func (i *Info) tryProbes(response []byte, probes []*Probe) bool {
	for _, probe := range probes {
		i.GetInfo(response, probe)
		if i.Found {
			return true
		}
	}
	return false
}

// GetInfo
func (i *Info) GetInfo(response []byte, probe *Probe) {
	//
	if len(response) <= 0 {
		common.LogDebug("")
		return
	}

	result := &i.Result
	var (
		softMatch Match
		softFound bool
	)

	//  fallback  Nmap  servicescan_read_handler
	// fallback : [, fallback..., NULL(TCP)]
	for depth := 0; depth < portfinger.MaxFallbacks+1; depth++ {
		fallback := probe.Fallbacks[depth]
		if fallback == nil {
			break
		}

		//  fallback
		if matched, match := i.processMatches(response, fallback.Matchs); matched {
			return //
		} else if match != nil && !softFound {
			//
			softFound = true
			softMatch = *match
		}
	}

	//
	if !i.Found {
		i.handleNoMatch(response, result, softFound, softMatch)
	}
}

// processMatches
func (i *Info) processMatches(response []byte, matches *[]Match) (bool, *Match) {
	var softMatch *Match

	for _, match := range *matches {
		if !match.MatchPattern(response) {
			continue
		}

		if !match.IsSoft {
			i.handleHardMatch(response, &match)
			return true, nil
		} else if softMatch == nil {
			tmpMatch := match
			softMatch = &tmpMatch
		}
	}

	return false, softMatch
}

// handleHardMatch
func (i *Info) handleHardMatch(response []byte, match *Match) {
	result := &i.Result
	extras := match.ParseVersionInfo(response)
	extrasMap := extras.ToMap()

	result.Service.Name = match.Service
	result.Extras = extrasMap
	result.Banner = portfinger.TrimBanner(string(response))
	result.Service.Extras = extrasMap

	//  microsoft-ds
	if result.Service.Name == "microsoft-ds" {
		common.LogDebug(" microsoft-ds ")
		result.Service.Extras["hostname"] = result.Banner
	}

	i.Found = true
	common.LogDebug(fmt.Sprintf(": %s, Banner: %s", result.Service.Name, result.Banner))
}

// handleNoMatch
func (i *Info) handleNoMatch(response []byte, result *Result, softFound bool, softMatch Match) {
	result.Banner = portfinger.TrimBanner(string(response))

	if !softFound {
		//  HTTP
		bannerLower := strings.ToLower(result.Banner)
		if strings.Contains(bannerLower, "http/") ||
			strings.Contains(bannerLower, "html") {
			common.LogDebug("HTTP")
			result.Service.Name = "http"
		} else {
			common.LogDebug("")
			result.Service.Name = "unknown"
		}
	} else {
		extras := softMatch.ParseVersionInfo(response)
		result.Service.Extras = extras.ToMap()
		result.Service.Name = softMatch.Service
		i.Found = true
		common.LogDebug(fmt.Sprintf(": %s", result.Service.Name))
	}
}

// Connect
func (i *Info) Connect(msg []byte) []byte {
	_ = i.Write(msg)
	reply, _ := i.Read()
	return reply
}

// setReadTimeout
func (i *Info) setReadTimeout(ms int) {
	if ms > 0 {
		i.readTimeoutMS = ms
	}
}

// getReadTimeout
func (i *Info) getReadTimeout() time.Duration {
	if i.readTimeoutMS > 0 {
		return time.Duration(i.readTimeoutMS) * time.Millisecond
	}
	return time.Duration(defaultReadTimeoutMS) * time.Millisecond
}

// WrTimeout ()
const WrTimeout = 3

// currentReadTimeoutMS
var defaultReadTimeoutMS = WrTimeout * 1000

// Write
func (i *Info) Write(msg []byte) error {
	if i.Conn == nil {
		return nil
	}

	//
	_ = i.Conn.SetWriteDeadline(time.Now().Add(time.Second * time.Duration(WrTimeout)))

	//
	_, err := i.Conn.Write(msg)
	if err != nil && strings.Contains(err.Error(), "close") {
		//
		oldConn := i.Conn
		i.Conn = nil
		_ = oldConn.Close()

		//  - SOCKS5
		newConn, retryErr := common.WrapperTcpWithTimeout("tcp", fmt.Sprintf("%s:%d", i.Address, i.Port), time.Duration(6)*time.Second)
		if retryErr != nil {
			return retryErr
		}

		//
		i.Conn = newConn
		_ = i.Conn.SetWriteDeadline(time.Now().Add(time.Second * time.Duration(WrTimeout)))
		_, err = i.Conn.Write(msg)

		//
		if err != nil {
			_ = i.Conn.Close()
			i.Conn = nil
		}
	}

	//
	if err == nil {
		i.Result.Send = msg
	}

	return err
}

// Read
func (i *Info) Read() ([]byte, error) {
	if i.Conn == nil {
		return nil, nil
	}

	//
	_ = i.Conn.SetReadDeadline(time.Now().Add(i.getReadTimeout()))

	//
	result, err := readFromConn(i.Conn)
	if err != nil && strings.Contains(err.Error(), "close") {
		return result, err
	}

	//
	if len(result) > 0 {
		i.Result.Recv = result
	}

	return result, err
}

// readFromConn
//
//	sync.Pool  GC
func readFromConn(conn net.Conn) ([]byte, error) {
	const size = 2 * 1024

	//
	bufInterface := readBufPool.Get()
	bufPtr, ok := bufInterface.(*[]byte)
	if !ok || bufPtr == nil {
		buf := make([]byte, size)
		bufPtr = &buf
	}
	buf := *bufPtr
	defer readBufPool.Put(bufPtr)

	var result []byte

	for {
		count, err := conn.Read(buf)

		if count > 0 {
			result = append(result, buf[:count]...)
		}

		if err != nil {
			if len(result) > 0 {
				return result, nil
			}
			if errors.Is(err, io.EOF) {
				return result, nil
			}
			return result, err
		}

		if count < size {
			return result, nil
		}
	}
}
