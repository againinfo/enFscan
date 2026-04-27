package parsers

import (
	"bufio"
	"encoding/hex"
	"fmt"
	"net"
	"os"
	"sort"
	"strconv"
	"strings"

	"github.com/shadow1ng/fscan/common/config"
)

/*
parsers.go -


- ParseIP()       - IP/CIDR/
- ParsePort()     -
- ReadLinesFromFile() -
- ParseUserPassFile() -
- ParseHashFile()     -
*/

// =============================================================================
// IP/
// =============================================================================

// ParseIP IP
// IPIPCIDR
func ParseIP(host string, filename string, nohosts ...string) ([]string, error) {
	var hosts []string

	//
	if filename != "" {
		fileHosts, err := ReadLinesFromFile(filename)
		if err != nil {
			return nil, fmt.Errorf(": %w", err)
		}
		for _, h := range fileHosts {
			parsed, err := parseHostString(h)
			if err != nil {
				continue //
			}
			hosts = append(hosts, parsed...)
		}
	}

	//
	if host != "" {
		hostList, err := parseHostString(host)
		if err != nil {
			return nil, fmt.Errorf(": %w", err)
		}
		hosts = append(hosts, hostList...)
	}

	//
	if len(nohosts) > 0 && nohosts[0] != "" {
		excludeList, err := parseHostString(nohosts[0])
		if err != nil {
			return nil, fmt.Errorf(": %w", err)
		}
		hosts = excludeFromList(hosts, excludeList)
	}

	//
	hosts = removeDuplicateStrings(hosts)
	sort.Strings(hosts)

	if len(hosts) == 0 {
		return nil, fmt.Errorf("")
	}

	return hosts, nil
}

// parseHostString
func parseHostString(host string) ([]string, error) {
	var hosts []string

	for _, h := range strings.Split(host, ",") {
		h = strings.TrimSpace(h)
		if h == "" {
			continue
		}

		switch {
		case h == "192":
			cidrHosts, err := parseIPCIDR("192.168.0.0/16", SimpleMaxHosts)
			if err != nil {
				return nil, err
			}
			hosts = append(hosts, cidrHosts...)
		case h == "172":
			cidrHosts, err := parseIPCIDR("172.16.0.0/12", SimpleMaxHosts)
			if err != nil {
				return nil, err
			}
			hosts = append(hosts, cidrHosts...)
		case h == "10":
			cidrHosts, err := parseIPCIDR("10.0.0.0/8", SimpleMaxHosts)
			if err != nil {
				return nil, err
			}
			hosts = append(hosts, cidrHosts...)
		case strings.Contains(h, "/"):
			cidrHosts, err := parseIPCIDR(h, SimpleMaxHosts)
			if err != nil {
				return nil, fmt.Errorf("CIDR %s: %w", h, err)
			}
			hosts = append(hosts, cidrHosts...)
		case strings.Contains(h, "-") && !strings.Contains(h, ":") && looksLikeIPRange(h):
			rangeHosts, err := parseIPRangeString(h, SimpleMaxHosts)
			if err != nil {
				return nil, fmt.Errorf("IP %s: %w", h, err)
			}
			hosts = append(hosts, rangeHosts...)
		default:
			hosts = append(hosts, h)
		}
	}

	return hosts, nil
}

// =============================================================================
//
// =============================================================================

// ParsePort
func ParsePort(ports string) []int {
	if ports == "" {
		return nil
	}

	var result []int

	//
	ports = expandPortGroups(ports)

	for _, portStr := range strings.Split(ports, ",") {
		portStr = strings.TrimSpace(portStr)
		if portStr == "" {
			continue
		}

		if strings.Contains(portStr, "-") {
			rangePorts := parsePortRange(portStr)
			result = append(result, rangePorts...)
		} else {
			if port, err := strconv.Atoi(portStr); err == nil {
				if port >= MinPort && port <= MaxPort {
					result = append(result, port)
				}
			}
		}
	}

	result = removeDuplicatePorts(result)
	sort.Ints(result)

	return result
}

// parsePortRange
func parsePortRange(rangeStr string) []int {
	parts := strings.Split(rangeStr, "-")
	if len(parts) != 2 {
		return nil
	}

	start, err1 := strconv.Atoi(strings.TrimSpace(parts[0]))
	end, err2 := strconv.Atoi(strings.TrimSpace(parts[1]))

	if err1 != nil || err2 != nil || start < MinPort || end > MaxPort || start > end {
		return nil
	}

	ports := make([]int, 0, end-start+1)
	for i := start; i <= end; i++ {
		ports = append(ports, i)
	}

	return ports
}

// expandPortGroups
func expandPortGroups(ports string) string {
	portGroups := config.GetPortGroups()
	result := ports
	for group, portList := range portGroups {
		result = strings.ReplaceAll(result, group, portList)
	}
	return result
}

// =============================================================================
//
// =============================================================================

// ReadLinesFromFile
func ReadLinesFromFile(filename string) ([]string, error) {
	file, err := os.Open(filename)
	if err != nil {
		return nil, err
	}
	defer file.Close()

	var lines []string
	scanner := bufio.NewScanner(file)
	for scanner.Scan() {
		line := strings.TrimSpace(scanner.Text())
		if line != "" && !strings.HasPrefix(line, "#") {
			lines = append(lines, line)
		}
	}

	return lines, scanner.Err()
}

// =============================================================================
//
// =============================================================================

// ParseUserPassFile :
func ParseUserPassFile(filename string) ([]config.CredentialPair, error) {
	lines, err := ReadLinesFromFile(filename)
	if err != nil {
		return nil, err
	}

	var pairs []config.CredentialPair
	for _, line := range lines {
		idx := strings.Index(line, ":")
		if idx == -1 {
			continue
		}

		user := strings.TrimSpace(line[:idx])
		pass := line[idx+1:] // trim

		if user == "" {
			continue
		}

		pairs = append(pairs, config.CredentialPair{
			Username: user,
			Password: pass,
		})
	}

	return pairs, nil
}

// ParseHashFile
func ParseHashFile(filename string) ([]string, [][]byte, error) {
	lines, err := ReadLinesFromFile(filename)
	if err != nil {
		return nil, nil, err
	}

	var hashValues []string
	var hashBytes [][]byte

	for _, line := range lines {
		line = strings.TrimSpace(line)
		if len(line) != 32 { // MD5
			continue
		}
		if !CompiledHashRegex.MatchString(line) {
			continue
		}

		hashValues = append(hashValues, line)
		if hashByte, err := hex.DecodeString(line); err == nil {
			hashBytes = append(hashBytes, hashByte)
		}
	}

	return hashValues, hashBytes, nil
}

// =============================================================================
//
// =============================================================================

// parseIPCIDR CIDR
func parseIPCIDR(cidr string, maxTargets int) ([]string, error) {
	_, ipNet, err := net.ParseCIDR(cidr)
	if err != nil {
		return nil, err
	}

	var ips []string
	ip := make(net.IP, len(ipNet.IP))
	copy(ip, ipNet.IP)

	count := 0
	for ipNet.Contains(ip) {
		ips = append(ips, ip.String())
		count++
		if count >= maxTargets {
			break
		}
		incrementIP(ip)
	}

	//
	if len(ips) > 2 {
		ips = ips[1 : len(ips)-1]
	}

	return ips, nil
}

// looksLikeIPRange IP
//
//	192.168.1.1-100  192.168.1.1-192.168.1.100
//	111-555.sss.com
func looksLikeIPRange(s string) bool {
	idx := strings.Index(s, "-")
	if idx == -1 {
		return false
	}
	//  - IP
	startPart := s[:idx]
	return net.ParseIP(startPart) != nil
}

// parseIPRangeString IP
func parseIPRangeString(rangeStr string, maxTargets int) ([]string, error) {
	parts := strings.Split(rangeStr, "-")
	if len(parts) != 2 {
		return nil, fmt.Errorf("IP: %s", rangeStr)
	}

	startIPStr := strings.TrimSpace(parts[0])
	endIPStr := strings.TrimSpace(parts[1])

	startIP := net.ParseIP(startIPStr)
	if startIP == nil {
		return nil, fmt.Errorf("IP: %s", startIPStr)
	}

	//  (: 192.168.1.1-100)
	if len(endIPStr) < 4 || !strings.Contains(endIPStr, ".") {
		return parseIPShortRange(startIPStr, endIPStr)
	}

	//  (: 192.168.1.1-192.168.1.100)
	endIP := net.ParseIP(endIPStr)
	if endIP == nil {
		return nil, fmt.Errorf("IP: %s", endIPStr)
	}

	return parseIPFullRange(startIP, endIP, maxTargets)
}

// parseIPShortRange IP
func parseIPShortRange(startIPStr, endSuffix string) ([]string, error) {
	endNum, err := strconv.Atoi(endSuffix)
	if err != nil || endNum > 255 {
		return nil, fmt.Errorf("IP: %s", endSuffix)
	}

	ipParts := strings.Split(startIPStr, ".")
	if len(ipParts) != 4 {
		return nil, fmt.Errorf("IP: %s", startIPStr)
	}

	prefixIP := strings.Join(ipParts[0:3], ".")
	startNum, err := strconv.Atoi(ipParts[3])
	if err != nil || startNum > endNum {
		return nil, fmt.Errorf("IP: %s-%s", startIPStr, endSuffix)
	}

	var allIP []string
	for i := startNum; i <= endNum; i++ {
		allIP = append(allIP, fmt.Sprintf("%s.%d", prefixIP, i))
	}

	return allIP, nil
}

// parseIPFullRange IP
func parseIPFullRange(startIP, endIP net.IP, maxTargets int) ([]string, error) {
	start4 := startIP.To4()
	end4 := endIP.To4()
	if start4 == nil || end4 == nil {
		return nil, fmt.Errorf("IPv4")
	}

	startInt := (int(start4[0]) << 24) | (int(start4[1]) << 16) | (int(start4[2]) << 8) | int(start4[3])
	endInt := (int(end4[0]) << 24) | (int(end4[1]) << 16) | (int(end4[2]) << 8) | int(end4[3])

	if startInt > endInt {
		return nil, fmt.Errorf("IPIP")
	}

	var ips []string
	current := make(net.IP, len(start4))
	copy(current, start4)

	count := 0
	for {
		ips = append(ips, current.String())
		count++

		if current.Equal(end4) || count >= maxTargets {
			break
		}
		incrementIP(current)
	}

	return ips, nil
}

// incrementIP IP
func incrementIP(ip net.IP) {
	for j := len(ip) - 1; j >= 0; j-- {
		ip[j]++
		if ip[j] > 0 {
			break
		}
	}
}

// excludeFromList
func excludeFromList(hosts, excludeList []string) []string {
	if len(excludeList) == 0 {
		return hosts
	}

	excludeMap := make(map[string]struct{}, len(excludeList))
	for _, e := range excludeList {
		excludeMap[e] = struct{}{}
	}

	result := make([]string, 0, len(hosts))
	for _, h := range hosts {
		if _, found := excludeMap[h]; !found {
			result = append(result, h)
		}
	}

	return result
}

// removeDuplicateStrings
func removeDuplicateStrings(slice []string) []string {
	if len(slice) == 0 {
		return nil
	}

	seen := make(map[string]struct{}, len(slice))
	result := make([]string, 0, len(slice))

	for _, item := range slice {
		if _, found := seen[item]; !found {
			seen[item] = struct{}{}
			result = append(result, item)
		}
	}

	return result
}

// removeDuplicatePorts
func removeDuplicatePorts(slice []int) []int {
	if len(slice) == 0 {
		return nil
	}

	seen := make(map[int]struct{}, len(slice))
	result := make([]int, 0, len(slice))

	for _, item := range slice {
		if _, found := seen[item]; !found {
			seen[item] = struct{}{}
			result = append(result, item)
		}
	}

	return result
}

// =============================================================================
