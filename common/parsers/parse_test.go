package parsers

import (
	"os"
	"path/filepath"
	"reflect"
	"sort"
	"testing"
)

/*
parse_test.go -

ParseIPParsePort

  -
  -
  -

"=
bug"
*/

// =============================================================================
// ParsePort -
// =============================================================================

// TestParsePort_Empty
//
// nil
//
// empty slice"
func TestParsePort_Empty(t *testing.T) {
	result := ParsePort("")

	if result != nil {
		t.Errorf("ParsePort(\"\") = %v, want nil", result)
	}

	t.Logf("✓ nil")
}

// TestParsePort_SinglePort
func TestParsePort_SinglePort(t *testing.T) {
	tests := []struct {
		name     string
		input    string
		expected []int
	}{
		{"HTTP", "80", []int{80}},
		{"HTTPS", "443", []int{443}},
		{"SSH", "22", []int{22}},
		{"MinPort", "1", []int{1}},
		{"MaxPort", "65535", []int{65535}},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			result := ParsePort(tt.input)

			if !reflect.DeepEqual(result, tt.expected) {
				t.Errorf("ParsePort(%q) = %v, want %v", tt.input, result, tt.expected)
			}

			t.Logf("✓ ParsePort(%q) → %v", tt.input, result)
		})
	}
}

// TestParsePort_MultiplePorts
func TestParsePort_MultiplePorts(t *testing.T) {
	tests := []struct {
		name     string
		input    string
		expected []int
	}{
		{
			"Web",
			"80,443,8080",
			[]int{80, 443, 8080},
		},
		{
			"",
			"3306,5432,27017",
			[]int{3306, 5432, 27017},
		},
		{
			"",
			" 80 , 443 , 8080 ",
			[]int{80, 443, 8080},
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			result := ParsePort(tt.input)

			if !reflect.DeepEqual(result, tt.expected) {
				t.Errorf("ParsePort(%q) = %v, want %v", tt.input, result, tt.expected)
			}

			t.Logf("✓ ParsePort(%q) → %v", tt.input, result)
		})
	}
}

// TestParsePort_PortRange
//
// 1-5[1,2,3,4,5][1,2,3,4]bug"
func TestParsePort_PortRange(t *testing.T) {
	tests := []struct {
		name     string
		input    string
		expected []int
	}{
		{
			"",
			"1-5",
			[]int{1, 2, 3, 4, 5},
		},
		{
			"HTTP",
			"8000-8003",
			[]int{8000, 8001, 8002, 8003},
		},
		{
			"",
			"80-80",
			[]int{80},
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			result := ParsePort(tt.input)

			if !reflect.DeepEqual(result, tt.expected) {
				t.Errorf("ParsePort(%q) = %v, want %v", tt.input, result, tt.expected)
			}

			t.Logf("✓ ParsePort(%q) → %v", tt.input, result)
		})
	}
}

// TestParsePort_MixedFormat
func TestParsePort_MixedFormat(t *testing.T) {
	tests := []struct {
		name     string
		input    string
		expected []int
	}{
		{
			"+",
			"80,100-102,443",
			[]int{80, 100, 101, 102, 443},
		},
		{
			"",
			"1-3,10-12",
			[]int{1, 2, 3, 10, 11, 12},
		},
		{
			"",
			"22,80-82,443,8000-8001",
			[]int{22, 80, 81, 82, 443, 8000, 8001},
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			result := ParsePort(tt.input)

			if !reflect.DeepEqual(result, tt.expected) {
				t.Errorf("ParsePort(%q) = %v, want %v", tt.input, result, tt.expected)
			}

			t.Logf("✓ ParsePort(%q) → %v", tt.input, result)
		})
	}
}

// TestParsePort_InvalidRange
func TestParsePort_InvalidRange(t *testing.T) {
	tests := []struct {
		name     string
		input    string
		expected []int
	}{
		{
			"",
			"100-50",
			nil,
		},
		{
			"",
			"65536-65540",
			nil,
		},
		{
			"",
			"0-5",
			nil,
		},
		{
			"",
			"80-90-100",
			nil,
		},
		{
			"",
			"abc-xyz",
			nil,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			result := ParsePort(tt.input)

			if !reflect.DeepEqual(result, tt.expected) {
				t.Errorf("ParsePort(%q) = %v, want %v", tt.input, result, tt.expected)
			}

			t.Logf("✓ ParsePort(%q) ", tt.input)
		})
	}
}

// TestParsePort_OutOfRange
func TestParsePort_OutOfRange(t *testing.T) {
	tests := []struct {
		name     string
		input    string
		expected []int
	}{
		{
			"0",
			"0",
			nil,
		},
		{
			"65536",
			"65536",
			nil,
		},
		{
			"",
			"0,80,443,65536",
			[]int{80, 443},
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			result := ParsePort(tt.input)

			if !reflect.DeepEqual(result, tt.expected) {
				t.Errorf("ParsePort(%q) = %v, want %v", tt.input, result, tt.expected)
			}

			t.Logf("✓ ParsePort(%q) ", tt.input)
		})
	}
}

// TestParsePort_Deduplicate
func TestParsePort_Deduplicate(t *testing.T) {
	tests := []struct {
		name     string
		input    string
		expected []int
	}{
		{
			"",
			"80,80,80",
			[]int{80},
		},
		{
			"",
			"80,443,80,22,443",
			[]int{22, 80, 443},
		},
		{
			"",
			"1-3,2-4",
			[]int{1, 2, 3, 4},
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			result := ParsePort(tt.input)

			if !reflect.DeepEqual(result, tt.expected) {
				t.Errorf("ParsePort(%q) = %v, want %v", tt.input, result, tt.expected)
			}

			//
			if !sort.IntsAreSorted(result) {
				t.Errorf("ParsePort(%q) : %v", tt.input, result)
			}

			t.Logf("✓ ParsePort(%q)  → %v", tt.input, result)
		})
	}
}

// TestParsePort_Sorted
func TestParsePort_Sorted(t *testing.T) {
	tests := []struct {
		name  string
		input string
	}{
		{"", "8080,22,443,80"},
		{"", "1000-1002,80-82"},
		{"", "443,100-102,22,80"},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			result := ParsePort(tt.input)

			if !sort.IntsAreSorted(result) {
				t.Errorf("ParsePort(%q) : %v", tt.input, result)
			}

			t.Logf("✓ ParsePort(%q) : %v", tt.input, result)
		})
	}
}

// TestParsePort_PortGroups
func TestParsePort_PortGroups(t *testing.T) {
	tests := []struct {
		name           string
		input          string
		shouldContain  []int
		shouldNotBeNil bool
	}{
		{
			"web",
			"web",
			[]int{80, 443, 8080, 8443},
			true,
		},
		{
			"all",
			"all",
			[]int{1, 100, 1000, 10000, 65535},
			true,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			result := ParsePort(tt.input)

			if tt.shouldNotBeNil && result == nil {
				t.Errorf("ParsePort(%q) = nil, want non-nil", tt.input)
				return
			}

			//
			resultMap := make(map[int]bool)
			for _, port := range result {
				resultMap[port] = true
			}

			for _, port := range tt.shouldContain {
				if !resultMap[port] {
					t.Errorf("ParsePort(%q)  %d", tt.input, port)
				}
			}

			t.Logf("✓ ParsePort(%q) %d", tt.input, len(result))
		})
	}
}

// TestParsePort_WhitespaceHandling
func TestParsePort_WhitespaceHandling(t *testing.T) {
	tests := []struct {
		name     string
		input    string
		expected []int
	}{
		{
			"",
			" 80 , 443 ",
			[]int{80, 443},
		},
		{
			"",
			" 1 - 3 ",
			[]int{1, 2, 3},
		},
		{
			"",
			"  80  ,  100 - 102  ,  443  ",
			[]int{80, 100, 101, 102, 443},
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			result := ParsePort(tt.input)

			if !reflect.DeepEqual(result, tt.expected) {
				t.Errorf("ParsePort(%q) = %v, want %v", tt.input, result, tt.expected)
			}

			t.Logf("✓ ParsePort(%q) ", tt.input)
		})
	}
}

// =============================================================================
// ParseIP - IP
// =============================================================================

// TestParseIP_SingleIP IP
func TestParseIP_SingleIP(t *testing.T) {
	tests := []struct {
		name     string
		host     string
		expected []string
	}{
		{
			"IPv4",
			"192.168.1.1",
			[]string{"192.168.1.1"},
		},
		{
			"",
			"example.com",
			[]string{"example.com"},
		},
		{
			"",
			"111-555.sss.com",
			[]string{"111-555.sss.com"},
		},
		{
			"",
			"my-test-server.example.com",
			[]string{"my-test-server.example.com"},
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			result, err := ParseIP(tt.host, "", "")

			if err != nil {
				t.Fatalf("ParseIP(%q) error = %v", tt.host, err)
			}

			if !reflect.DeepEqual(result, tt.expected) {
				t.Errorf("ParseIP(%q) = %v, want %v", tt.host, result, tt.expected)
			}

			t.Logf("✓ ParseIP(%q) → %v", tt.host, result)
		})
	}
}

// TestParseIP_MultipleIPs IP
func TestParseIP_MultipleIPs(t *testing.T) {
	tests := []struct {
		name     string
		host     string
		expected []string
	}{
		{
			"IP",
			"192.168.1.1,192.168.1.2",
			[]string{"192.168.1.1", "192.168.1.2"},
		},
		{
			"IP",
			" 192.168.1.1 , 192.168.1.2 , 192.168.1.3 ",
			[]string{"192.168.1.1", "192.168.1.2", "192.168.1.3"},
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			result, err := ParseIP(tt.host, "", "")

			if err != nil {
				t.Fatalf("ParseIP(%q) error = %v", tt.host, err)
			}

			if !reflect.DeepEqual(result, tt.expected) {
				t.Errorf("ParseIP(%q) = %v, want %v", tt.host, result, tt.expected)
			}

			t.Logf("✓ ParseIP(%q) → %dIP", tt.host, len(result))
		})
	}
}

// TestParseIP_CIDR CIDR
//
// CIDRIP
func TestParseIP_CIDR(t *testing.T) {
	tests := []struct {
		name        string
		cidr        string
		expectCount int
	}{
		{
			"/30",
			"192.168.1.0/30",
			2, // .1, .2 ()
		},
		{
			"/29",
			"10.0.0.0/29",
			6, // .1-.6
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			result, err := ParseIP(tt.cidr, "", "")

			if err != nil {
				t.Fatalf("ParseIP(%q) error = %v", tt.cidr, err)
			}

			if len(result) != tt.expectCount {
				t.Errorf("ParseIP(%q) %dIP%d",
					tt.cidr, len(result), tt.expectCount)
			}

			//
			if !sort.StringsAreSorted(result) {
				t.Errorf("ParseIP(%q) ", tt.cidr)
			}

			t.Logf("✓ ParseIP(%q) → %dIP", tt.cidr, len(result))
		})
	}
}

// TestParseIP_IPRange IP
func TestParseIP_IPRange(t *testing.T) {
	tests := []struct {
		name        string
		rangeStr    string
		expectCount int
	}{
		{
			"",
			"192.168.1.1-3",
			3,
		},
		{
			"IP",
			"192.168.1.1-1",
			1,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			result, err := ParseIP(tt.rangeStr, "", "")

			if err != nil {
				t.Fatalf("ParseIP(%q) error = %v", tt.rangeStr, err)
			}

			if len(result) != tt.expectCount {
				t.Errorf("ParseIP(%q) %dIP%d",
					tt.rangeStr, len(result), tt.expectCount)
			}

			t.Logf("✓ ParseIP(%q) → %dIP", tt.rangeStr, len(result))
		})
	}
}

// TestParseIP_FromFile
//
// IP
func TestParseIP_FromFile(t *testing.T) {
	//
	tmpDir := t.TempDir()
	hostFile := filepath.Join(tmpDir, "hosts.txt")

	content := `# 
192.168.1.1
192.168.1.2

# 
192.168.1.3
`

	if err := os.WriteFile(hostFile, []byte(content), 0600); err != nil {
		t.Fatalf(": %v", err)
	}

	result, err := ParseIP("", hostFile, "")

	if err != nil {
		t.Fatalf("ParseIP(file=%q) error = %v", hostFile, err)
	}

	expected := []string{"192.168.1.1", "192.168.1.2", "192.168.1.3"}
	if !reflect.DeepEqual(result, expected) {
		t.Errorf("ParseIP(file) = %v, want %v", result, expected)
	}

	t.Logf("✓ %dIP", len(result))
}

// TestParseIP_FileNotFound
func TestParseIP_FileNotFound(t *testing.T) {
	_, err := ParseIP("", "nonexistent_file_12345.txt", "")

	if err == nil {
		t.Error("ParseIP() ")
	}

	t.Logf("✓ : %v", err)
}

// TestParseIP_Exclude
func TestParseIP_Exclude(t *testing.T) {
	tests := []struct {
		name     string
		hosts    string
		exclude  string
		expected []string
	}{
		{
			"",
			"192.168.1.1,192.168.1.2,192.168.1.3",
			"192.168.1.2",
			[]string{"192.168.1.1", "192.168.1.3"},
		},
		{
			"",
			"192.168.1.1,192.168.1.2,192.168.1.3",
			"192.168.1.1,192.168.1.3",
			[]string{"192.168.1.2"},
		},
		{
			"",
			"192.168.1.1,192.168.1.2",
			"192.168.1.100",
			[]string{"192.168.1.1", "192.168.1.2"},
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			result, err := ParseIP(tt.hosts, "", tt.exclude)

			if err != nil {
				t.Fatalf("ParseIP error = %v", err)
			}

			if !reflect.DeepEqual(result, tt.expected) {
				t.Errorf("ParseIP(hosts=%q, exclude=%q) = %v, want %v",
					tt.hosts, tt.exclude, result, tt.expected)
			}

			t.Logf("✓ : %d → %d",
				len(tt.expected)+len(result)-len(tt.expected), len(result))
		})
	}
}

// TestParseIP_Deduplicate
func TestParseIP_Deduplicate(t *testing.T) {
	result, err := ParseIP("192.168.1.1,192.168.1.1,192.168.1.2,192.168.1.2", "", "")

	if err != nil {
		t.Fatalf("ParseIP error = %v", err)
	}

	expected := []string{"192.168.1.1", "192.168.1.2"}
	if !reflect.DeepEqual(result, expected) {
		t.Errorf("ParseIP(IP) = %v, want %v", result, expected)
	}

	t.Logf("✓ : 4 → %d", len(result))
}

// TestParseIP_Sorted
func TestParseIP_Sorted(t *testing.T) {
	result, err := ParseIP("192.168.1.3,192.168.1.1,192.168.1.2", "", "")

	if err != nil {
		t.Fatalf("ParseIP error = %v", err)
	}

	if !sort.StringsAreSorted(result) {
		t.Errorf("ParseIP : %v", result)
	}

	t.Logf("✓ : %v", result)
}

// TestParseIP_NoHosts
func TestParseIP_NoHosts(t *testing.T) {
	_, err := ParseIP("", "", "")

	if err == nil {
		t.Error("ParseIP() ")
	}

	if err.Error() != "" {
		t.Errorf(": %v", err)
	}

	t.Logf("✓ ")
}

// TestParseIP_MixedSources
func TestParseIP_MixedSources(t *testing.T) {
	//
	tmpDir := t.TempDir()
	hostFile := filepath.Join(tmpDir, "hosts.txt")

	if err := os.WriteFile(hostFile, []byte("192.168.1.1\n192.168.1.2\n"), 0600); err != nil {
		t.Fatalf(": %v", err)
	}

	//  +
	result, err := ParseIP("192.168.1.3,192.168.1.4", hostFile, "")

	if err != nil {
		t.Fatalf("ParseIP error = %v", err)
	}

	expected := []string{"192.168.1.1", "192.168.1.2", "192.168.1.3", "192.168.1.4"}
	if !reflect.DeepEqual(result, expected) {
		t.Errorf("ParseIP() = %v, want %v", result, expected)
	}

	t.Logf("✓ : %dIP", len(result))
}

// =============================================================================
//
// =============================================================================

// TestParsePortRange
func TestParsePortRange(t *testing.T) {
	tests := []struct {
		name     string
		input    string
		expected []int
	}{
		{"", "1-5", []int{1, 2, 3, 4, 5}},
		{"", "80-80", []int{80}},
		{"", "5-1", nil},
		{"", "65535-65540", nil},
		{"", "1-2-3", nil},
		{"", "a-b", nil},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			result := parsePortRange(tt.input)

			if !reflect.DeepEqual(result, tt.expected) {
				t.Errorf("parsePortRange(%q) = %v, want %v", tt.input, result, tt.expected)
			}
		})
	}
}

// TestExcludeHosts
func TestExcludeHosts(t *testing.T) {
	hosts := []string{"host1", "host2", "host3", "host4"}
	exclude := []string{"host2", "host4"}

	result := excludeFromList(hosts, exclude)
	expected := []string{"host1", "host3"}

	if !reflect.DeepEqual(result, expected) {
		t.Errorf("excludeFromList = %v, want %v", result, expected)
	}

	t.Logf("✓ excludeFromList: %d → %d", len(hosts), len(result))
}

// TestExcludeHosts_EmptyExclude
func TestExcludeHosts_EmptyExclude(t *testing.T) {
	hosts := []string{"host1", "host2"}
	result := excludeFromList(hosts, []string{})

	if !reflect.DeepEqual(result, hosts) {
		t.Errorf("excludeFromList() ")
	}
}

// TestRemoveDuplicates
func TestRemoveDuplicates(t *testing.T) {
	input := []string{"a", "b", "a", "c", "b", "d"}
	result := removeDuplicateStrings(input)

	//
	seen := make(map[string]bool)
	for _, item := range result {
		if seen[item] {
			t.Errorf("removeDuplicateStrings : %s", item)
		}
		seen[item] = true
	}

	//
	if len(result) != 4 {
		t.Errorf("removeDuplicateStrings %d4", len(result))
	}

	t.Logf("✓ removeDuplicateStrings: %d → %d", len(input), len(result))
}

// TestRemoveDuplicatePorts
func TestRemoveDuplicatePorts(t *testing.T) {
	input := []int{80, 443, 80, 22, 443, 8080}
	result := removeDuplicatePorts(input)

	//
	seen := make(map[int]bool)
	for _, port := range result {
		if seen[port] {
			t.Errorf("removeDuplicatePorts : %d", port)
		}
		seen[port] = true
	}

	//
	if len(result) != 4 {
		t.Errorf("removeDuplicatePorts %d4", len(result))
	}

	t.Logf("✓ removeDuplicatePorts: %d → %d", len(input), len(result))
}

// =============================================================================
//  - IP
// =============================================================================

// TestParseIP_InternalNetworkShortcuts
func TestParseIP_InternalNetworkShortcuts(t *testing.T) {
	tests := []struct {
		name        string
		shortcut    string
		expectMin   int // IP
		sampleCheck string
	}{
		{
			"192",
			"192",
			100, // 192.168.0.0/16
			"192.168.",
		},
		{
			"172",
			"172",
			100, // 172.16.0.0/12
			"172.",
		},
		{
			"10",
			"10",
			100, // 10.0.0.0/8
			"10.",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			result, err := ParseIP(tt.shortcut, "", "")

			if err != nil {
				t.Fatalf("ParseIP(%q) error = %v", tt.shortcut, err)
			}

			if len(result) < tt.expectMin {
				t.Errorf("ParseIP(%q) %dIP%d",
					tt.shortcut, len(result), tt.expectMin)
			}

			//
			hasMatch := false
			for _, ip := range result[:min(10, len(result))] {
				if len(ip) >= len(tt.sampleCheck) && ip[:len(tt.sampleCheck)] == tt.sampleCheck {
					hasMatch = true
					break
				}
			}
			if !hasMatch {
				t.Errorf("ParseIP(%q)  %q", tt.shortcut, tt.sampleCheck)
			}

			t.Logf("✓ ParseIP(%q) → %dIP", tt.shortcut, len(result))
		})
	}
}

// TestParseIP_FullIPRange IP
func TestParseIP_FullIPRange(t *testing.T) {
	tests := []struct {
		name        string
		rangeStr    string
		expectCount int
		expectFirst string
		expectLast  string
	}{
		{
			"",
			"192.168.1.1-192.168.1.5",
			5,
			"192.168.1.1",
			"192.168.1.5",
		},
		{
			"",
			"192.168.1.254-192.168.2.2",
			5, // .254, .255, .0, .1, .2
			"192.168.1.254",
			"192.168.2.2",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			result, err := ParseIP(tt.rangeStr, "", "")

			if err != nil {
				t.Fatalf("ParseIP(%q) error = %v", tt.rangeStr, err)
			}

			if len(result) != tt.expectCount {
				t.Errorf("ParseIP(%q) %dIP%d",
					tt.rangeStr, len(result), tt.expectCount)
			}

			if len(result) > 0 && result[0] != tt.expectFirst {
				t.Errorf("ParseIP(%q) IP = %q %q",
					tt.rangeStr, result[0], tt.expectFirst)
			}

			if len(result) > 0 && result[len(result)-1] != tt.expectLast {
				t.Errorf("ParseIP(%q) IP = %q %q",
					tt.rangeStr, result[len(result)-1], tt.expectLast)
			}

			t.Logf("✓ ParseIP(%q) → %v", tt.rangeStr, result)
		})
	}
}

// TestParseIP_InvalidCIDR CIDR
func TestParseIP_InvalidCIDR(t *testing.T) {
	tests := []struct {
		name      string
		cidr      string
		expectErr bool
	}{
		{"/33", "192.168.1.0/33", true},
		{"/0", "192.168.1.0/0", false}, // /0
		{"", "192.168.1.0/abc", true},
		{"", "192.168.1.0/", true},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			_, err := ParseIP(tt.cidr, "", "")

			if tt.expectErr && err == nil {
				t.Errorf("ParseIP(%q) ", tt.cidr)
			}
			if !tt.expectErr && err != nil {
				t.Errorf("ParseIP(%q) : %v", tt.cidr, err)
			}

			t.Logf("✓ ParseIP(%q) ", tt.cidr)
		})
	}
}

// TestParseIP_InvalidIPRange IP
func TestParseIP_InvalidIPRange(t *testing.T) {
	tests := []struct {
		name      string
		rangeStr  string
		expectErr bool
	}{
		{"", "192.168.1.100-50", true},
		{"255", "192.168.1.1-256", true},
		// : "999.999.999.999-192.168.1.100"
		//  looksLikeIPRange IP
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			_, err := ParseIP(tt.rangeStr, "", "")

			if tt.expectErr && err == nil {
				t.Errorf("ParseIP(%q) ", tt.rangeStr)
				return
			}
			if !tt.expectErr && err != nil {
				t.Errorf("ParseIP(%q) : %v", tt.rangeStr, err)
				return
			}

			t.Logf("✓ ParseIP(%q) ", tt.rangeStr)
		})
	}
}

// =============================================================================
//  -
// =============================================================================

// TestReadLinesFromFile_WindowsLineEndings Windows
func TestReadLinesFromFile_WindowsLineEndings(t *testing.T) {
	tmpDir := t.TempDir()
	testFile := filepath.Join(tmpDir, "crlf.txt")

	// Windows: CRLF
	content := "line1\r\nline2\r\nline3\r\n"
	if err := os.WriteFile(testFile, []byte(content), 0600); err != nil {
		t.Fatalf(": %v", err)
	}

	result, err := ReadLinesFromFile(testFile)
	if err != nil {
		t.Fatalf("ReadLinesFromFile error = %v", err)
	}

	// 3\r
	if len(result) != 3 {
		t.Errorf("ReadLinesFromFile %d3", len(result))
	}

	for i, line := range result {
		if len(line) > 0 && line[len(line)-1] == '\r' {
			t.Errorf("%d\\r: %q", i+1, line)
		}
	}

	t.Logf("✓ Windows: %v", result)
}

// TestReadLinesFromFile_OnlyComments
func TestReadLinesFromFile_OnlyComments(t *testing.T) {
	tmpDir := t.TempDir()
	testFile := filepath.Join(tmpDir, "comments.txt")

	content := `# comment 1
# comment 2
# comment 3
`
	if err := os.WriteFile(testFile, []byte(content), 0600); err != nil {
		t.Fatalf(": %v", err)
	}

	result, err := ReadLinesFromFile(testFile)
	if err != nil {
		t.Fatalf("ReadLinesFromFile error = %v", err)
	}

	if len(result) != 0 {
		t.Errorf(": %v", result)
	}

	t.Logf("✓ ")
}

// TestReadLinesFromFile_EmptyFile
func TestReadLinesFromFile_EmptyFile(t *testing.T) {
	tmpDir := t.TempDir()
	testFile := filepath.Join(tmpDir, "empty.txt")

	if err := os.WriteFile(testFile, []byte(""), 0600); err != nil {
		t.Fatalf(": %v", err)
	}

	result, err := ReadLinesFromFile(testFile)
	if err != nil {
		t.Fatalf("ReadLinesFromFile error = %v", err)
	}

	if len(result) != 0 {
		t.Errorf(": %v", result)
	}

	t.Logf("✓ ")
}

// TestReadLinesFromFile_MixedContent
func TestReadLinesFromFile_MixedContent(t *testing.T) {
	tmpDir := t.TempDir()
	testFile := filepath.Join(tmpDir, "mixed.txt")

	content := `# Header comment
192.168.1.1
  # indented comment
192.168.1.2

   192.168.1.3
# trailing comment
`
	if err := os.WriteFile(testFile, []byte(content), 0600); err != nil {
		t.Fatalf(": %v", err)
	}

	result, err := ReadLinesFromFile(testFile)
	if err != nil {
		t.Fatalf("ReadLinesFromFile error = %v", err)
	}

	expected := []string{"192.168.1.1", "192.168.1.2", "192.168.1.3"}
	if !reflect.DeepEqual(result, expected) {
		t.Errorf("ReadLinesFromFile = %v, want %v", result, expected)
	}

	t.Logf("✓ : %v", result)
}

// =============================================================================
//  -
// =============================================================================

// TestParseUserPassFile
func TestParseUserPassFile(t *testing.T) {
	tmpDir := t.TempDir()
	testFile := filepath.Join(tmpDir, "userpass.txt")

	content := `admin:password123
root:toor
# comment line
user:pass:with:colons
:emptyuser
nopassword
test:
`
	if err := os.WriteFile(testFile, []byte(content), 0600); err != nil {
		t.Fatalf(": %v", err)
	}

	result, err := ParseUserPassFile(testFile)
	if err != nil {
		t.Fatalf("ParseUserPassFile error = %v", err)
	}

	//
	tests := []struct {
		username string
		password string
	}{
		{"admin", "password123"},
		{"root", "toor"},
		{"user", "pass:with:colons"}, //
		{"test", ""},                 //
	}

	if len(result) != len(tests) {
		t.Errorf("ParseUserPassFile %d%d", len(result), len(tests))
	}

	for i, tt := range tests {
		if i >= len(result) {
			break
		}
		if result[i].Username != tt.username || result[i].Password != tt.password {
			t.Errorf("%d: got (%q, %q), want (%q, %q)",
				i, result[i].Username, result[i].Password, tt.username, tt.password)
		}
	}

	t.Logf("✓ : %d", len(result))
}

// TestParseHashFile
func TestParseHashFile(t *testing.T) {
	tmpDir := t.TempDir()
	testFile := filepath.Join(tmpDir, "hashes.txt")

	content := `# MD5 hashes
5d41402abc4b2a76b9719d911017c592
098f6bcd4621d373cade4e832627b4f6
# invalid hash (too short)
5d41402abc4b2a76
# invalid hash (non-hex)
zzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzz
# valid hash
d41d8cd98f00b204e9800998ecf8427e
`
	if err := os.WriteFile(testFile, []byte(content), 0600); err != nil {
		t.Fatalf(": %v", err)
	}

	hashValues, hashBytes, err := ParseHashFile(testFile)
	if err != nil {
		t.Fatalf("ParseHashFile error = %v", err)
	}

	// 3hash
	if len(hashValues) != 3 {
		t.Errorf("ParseHashFile %dhash3", len(hashValues))
	}

	if len(hashBytes) != 3 {
		t.Errorf("ParseHashFile hashBytes %d3", len(hashBytes))
	}

	// hash bytes
	for i, hb := range hashBytes {
		if len(hb) != 16 { // MD5 = 16 bytes
			t.Errorf("hashBytes[%d] =%d16", i, len(hb))
		}
	}

	t.Logf("✓ : %dhash", len(hashValues))
}

// =============================================================================
//  -
// =============================================================================

// TestParsePort_LargeRange
func TestParsePort_LargeRange(t *testing.T) {
	result := ParsePort("1-1000")

	if len(result) != 1000 {
		t.Errorf("ParsePort(1-1000) %d1000", len(result))
	}

	//
	if result[0] != 1 || result[len(result)-1] != 1000 {
		t.Errorf("ParsePort(1-1000) : first=%d, last=%d",
			result[0], result[len(result)-1])
	}

	t.Logf("✓ : %d", len(result))
}

// TestParsePort_EmptyElements
func TestParsePort_EmptyElements(t *testing.T) {
	tests := []struct {
		name     string
		input    string
		expected []int
	}{
		{"", "80,,443", []int{80, 443}},
		{"", ",80,443", []int{80, 443}},
		{"", "80,443,", []int{80, 443}},
		{"", "80,,,443,,,", []int{80, 443}},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			result := ParsePort(tt.input)

			if !reflect.DeepEqual(result, tt.expected) {
				t.Errorf("ParsePort(%q) = %v, want %v", tt.input, result, tt.expected)
			}

			t.Logf("✓ ParsePort(%q) ", tt.input)
		})
	}
}

// =============================================================================
//
// =============================================================================

func min(a, b int) int {
	if a < b {
		return a
	}
	return b
}
