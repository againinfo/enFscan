//go:build plugin_findnet || !plugin_selective

package services

import (
	"bytes"
	"context"
	"encoding/hex"
	"fmt"
	"net"
	"regexp"
	"strconv"
	"strings"
	"time"
	"unicode"

	"github.com/shadow1ng/fscan/common"
	"github.com/shadow1ng/fscan/plugins"
)

var validHostnameRegex = regexp.MustCompile(`^[a-zA-Z0-9][a-zA-Z0-9-]*[a-zA-Z0-9]$`)

// FindNetPlugin Windows - RPC
type FindNetPlugin struct {
	plugins.BasePlugin
}

// NewFindNetPlugin FindNet
func NewFindNetPlugin() *FindNetPlugin {
	return &FindNetPlugin{
		BasePlugin: plugins.NewBasePlugin("findnet"),
	}
}

// GetPorts Plugin

// Scan FindNet - Windows
func (p *FindNetPlugin) Scan(ctx context.Context, info *common.HostInfo, config *common.Config, state *common.State) *ScanResult {
	target := info.Target()

	// RPC
	if info.Port != 135 {
		return &ScanResult{
			Success: false,
			Service: "findnet",
			Error:   fmt.Errorf("FindNetRPC135"),
		}
	}

	// WrapperTcpWithTimeout
	conn, err := common.WrapperTcpWithTimeout("tcp", target, config.Timeout)
	if err != nil {
		state.IncrementTCPFailedPacketCount()
		return &ScanResult{
			Success: false,
			Service: "findnet",
			Error:   fmt.Errorf("RPC: %w", err),
		}
	}
	defer func() { _ = conn.Close() }()

	//
	_ = conn.SetDeadline(time.Now().Add(config.Timeout))

	// RPC
	networkInfo, err := p.performNetworkDiscovery(conn)
	if err != nil {
		state.IncrementTCPFailedPacketCount()
		return &ScanResult{
			Success: false,
			Service: "findnet",
			Error:   err,
		}
	}

	state.IncrementTCPSuccessPacketCount()

	//  ()
	if networkInfo.Valid {
		var lines []string
		//
		if networkInfo.Hostname != "" {
			lines = append(lines, fmt.Sprintf("NetInfo %s [%s]", target, networkInfo.Hostname))
		}
		// IP
		for _, ip := range networkInfo.IPv4Addrs {
			lines = append(lines, fmt.Sprintf("NetInfo %s   -> %s", target, ip))
		}
		//
		if len(lines) > 0 {
			common.LogSuccess(strings.Join(lines, "\n"))
		}
	}

	return &ScanResult{
		Success: networkInfo.Valid,
		Service: "findnet",
		Banner:  networkInfo.Summary(),
	}
}

// NetworkInfo
type NetworkInfo struct {
	Valid     bool
	Hostname  string
	IPv4Addrs []string
	IPv6Addrs []string
}

// Summary
func (ni *NetworkInfo) Summary() string {
	if !ni.Valid {
		return ""
	}

	var parts []string
	if ni.Hostname != "" {
		parts = append(parts, fmt.Sprintf(": %s", ni.Hostname))
	}
	if len(ni.IPv4Addrs) > 0 {
		parts = append(parts, fmt.Sprintf("IPv4: %d", len(ni.IPv4Addrs)))
	}
	if len(ni.IPv6Addrs) > 0 {
		parts = append(parts, fmt.Sprintf("IPv6: %d", len(ni.IPv6Addrs)))
	}

	if len(parts) == 0 {
		return ""
	}
	return strings.Join(parts, ", ")
}

// RPC
var (
	rpcBuffer1, _ = hex.DecodeString("05000b03100000004800000001000000b810b810000000000100000000000100c4fefc9960521b10bbcb00aa0021347a00000000045d888aeb1cc9119fe808002b10486002000000")
	rpcBuffer2, _ = hex.DecodeString("050000031000000018000000010000000000000000000500")
	rpcBuffer3, _ = hex.DecodeString("0900ffff0000")
)

// performNetworkDiscovery RPC
func (p *FindNetPlugin) performNetworkDiscovery(conn net.Conn) (*NetworkInfo, error) {
	// RPC
	if _, err := conn.Write(rpcBuffer1); err != nil {
		return nil, fmt.Errorf("RPC1: %w", err)
	}

	//
	reply := make([]byte, 4096)
	if _, err := conn.Read(reply); err != nil {
		return nil, fmt.Errorf("RPC1: %w", err)
	}

	// RPC
	if _, err := conn.Write(rpcBuffer2); err != nil {
		return nil, fmt.Errorf("RPC2: %w", err)
	}

	//
	n, err := conn.Read(reply)
	if err != nil || n < 42 {
		return nil, fmt.Errorf("RPC2: %w", err)
	}

	//
	responseData := reply[42:]

	//
	for i := 0; i < len(responseData)-5; i++ {
		if bytes.Equal(responseData[i:i+6], rpcBuffer3) {
			responseData = responseData[:i-4]
			break
		}
	}

	//
	return p.parseNetworkInfo(responseData), nil
}

// parseNetworkInfo RPC
func (p *FindNetPlugin) parseNetworkInfo(data []byte) *NetworkInfo {
	info := &NetworkInfo{
		Valid:     false,
		IPv4Addrs: []string{},
		IPv6Addrs: []string{},
	}

	encodedStr := hex.EncodeToString(data)

	//
	var hostName string
	for i := 0; i < len(encodedStr)-4; i += 4 {
		if encodedStr[i:i+4] == "0000" {
			break
		}
		hostName += encodedStr[i : i+4]
	}

	if hostName != "" {
		name := p.hexUnicodeToString(hostName)
		if p.isValidHostname(name) {
			info.Hostname = name
			info.Valid = true
		}
	}

	//
	seenAddresses := make(map[string]struct{})

	//
	netInfo := strings.ReplaceAll(encodedStr, "0700", "")
	segments := strings.Split(netInfo, "000000")

	//
	for _, segment := range segments {
		if len(segment) == 0 {
			continue
		}

		if len(segment)%2 != 0 {
			segment = segment + "0"
		}

		addrBytes, err := hex.DecodeString(segment)
		if err != nil {
			continue
		}

		addr := p.cleanAndValidateAddress(addrBytes)
		if _, exists := seenAddresses[addr]; addr != "" && !exists {
			seenAddresses[addr] = struct{}{}
			info.Valid = true

			if strings.Contains(addr, ":") {
				info.IPv6Addrs = append(info.IPv6Addrs, addr)
			} else if net.ParseIP(addr) != nil {
				info.IPv4Addrs = append(info.IPv4Addrs, addr)
			}
		}
	}

	return info
}

// hexUnicodeToString Unicode
func (p *FindNetPlugin) hexUnicodeToString(src string) string {
	if len(src)%4 != 0 {
		src += strings.Repeat("0", 4-len(src)%4)
	}

	var result strings.Builder
	for i := 0; i < len(src); i += 4 {
		if i+4 > len(src) {
			break
		}

		charCode, err := strconv.ParseInt(src[i+2:i+4]+src[i:i+2], 16, 32)
		if err != nil {
			continue
		}

		if unicode.IsPrint(rune(charCode)) {
			result.WriteRune(rune(charCode))
		}
	}

	return result.String()
}

// isValidHostname
func (p *FindNetPlugin) isValidHostname(name string) bool {
	if len(name) == 0 || len(name) > 255 {
		return false
	}
	return validHostnameRegex.MatchString(name)
}

// isValidNetworkAddress
func (p *FindNetPlugin) isValidNetworkAddress(addr string) bool {
	// IPv4IPv6
	if ip := net.ParseIP(addr); ip != nil {
		return true
	}

	//
	return p.isValidHostname(addr)
}

// cleanAndValidateAddress
func (p *FindNetPlugin) cleanAndValidateAddress(data []byte) string {
	//
	addr := strings.Map(func(r rune) rune {
		if unicode.IsPrint(r) {
			return r
		}
		return -1
	}, string(data))

	//
	addr = strings.TrimSpace(addr)

	if p.isValidNetworkAddress(addr) {
		return addr
	}
	return ""
}

// init
func init() {
	//
	RegisterPluginWithPorts("findnet", func() Plugin {
		return NewFindNetPlugin()
	}, []int{135})
}
