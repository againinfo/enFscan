package core

import (
	"fmt"
	"sync"
	"testing"
	"time"
)

// TestCheckSum ICMPRFC 1071
func TestCheckSum(t *testing.T) {
	tests := []struct {
		name     string
		msg      []byte
		expected uint16
	}{
		{
			name:     "ICMP Echo",
			msg:      []byte{8, 0, 0, 0, 0, 1, 0, 1},
			expected: 0xf7fd,
		},
		{
			name:     "",
			msg:      []byte{0x00, 0x01, 0x02, 0x03},
			expected: 0xfdfb,
		},
		{
			name:     "",
			msg:      []byte{0x00, 0x01, 0x02},
			expected: 0xfdfe,
		},
		{
			name:     "",
			msg:      make([]byte, 8),
			expected: 0xffff,
		},
		{
			name:     "0xFF",
			msg:      []byte{0xff, 0xff, 0xff, 0xff},
			expected: 0x0000,
		},
		{
			name:     "",
			msg:      []byte{0x12},
			expected: 0xedff,
		},
		{
			name:     "",
			msg:      []byte{0x12, 0x34},
			expected: 0xedcb,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			result := checkSum(tt.msg)
			if result != tt.expected {
				t.Errorf("checkSum() = 0x%04x,  0x%04x", result, tt.expected)
			}
		})
	}
}

// TestCheckSum_Idempotent
func TestCheckSum_Idempotent(t *testing.T) {
	testCases := [][]byte{
		{8, 0, 0, 0, 0, 1, 0, 1},
		{0x12, 0x34, 0x56, 0x78},
		make([]byte, 40),
	}

	for i, msg := range testCases {
		t.Run(fmt.Sprintf("case_%d", i), func(t *testing.T) {
			checksum1 := checkSum(msg)
			checksum2 := checkSum(msg)

			if checksum1 != checksum2 {
				t.Errorf(": =0x%04x, =0x%04x", checksum1, checksum2)
			}
		})
	}
}

// TestCheckSum_EdgeCases checkSum
func TestCheckSum_EdgeCases(t *testing.T) {
	t.Run("", func(t *testing.T) {
		result := checkSum([]byte{})
		if result != 0xffff {
			t.Errorf(" 0xffff,  0x%04x", result)
		}
	})

	t.Run("-40ICMP", func(t *testing.T) {
		msg := make([]byte, 40)
		msg[0] = 8 // Echo Request
		result := checkSum(msg)
		// panic
		if result == 0 {
			t.Log("40")
		}
	})
}

// TestGenSequence ICMP
func TestGenSequence(t *testing.T) {
	tests := []struct {
		name      string
		input     int16
		expectedH byte
		expectedL byte
	}{
		{
			name:      "1",
			input:     1,
			expectedH: 0x00,
			expectedL: 0x01,
		},
		{
			name:      "256",
			input:     256,
			expectedH: 0x01,
			expectedL: 0x00,
		},
		{
			name:      "0",
			input:     0,
			expectedH: 0x00,
			expectedL: 0x00,
		},
		{
			name:      "0x1234",
			input:     0x1234,
			expectedH: 0x12,
			expectedL: 0x34,
		},
		{
			name:      "",
			input:     -1,
			expectedH: 0xff,
			expectedL: 0xff,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			h, l := genSequence(tt.input)
			if h != tt.expectedH || l != tt.expectedL {
				t.Errorf("genSequence(%d) = (0x%02x, 0x%02x),  (0x%02x, 0x%02x)",
					tt.input, h, l, tt.expectedH, tt.expectedL)
			}
		})
	}
}

// TestGenIdentifier
func TestGenIdentifier(t *testing.T) {
	tests := []struct {
		name      string
		host      string
		expectedH byte
		expectedL byte
		shouldRun bool
	}{
		{
			name:      "IP",
			host:      "192.168.1.1",
			expectedH: '1',
			expectedL: '9',
			shouldRun: true,
		},
		{
			name:      "",
			host:      "example.com",
			expectedH: 'e',
			expectedL: 'x',
			shouldRun: true,
		},
		{
			name:      "",
			host:      "ab",
			expectedH: 'a',
			expectedL: 'b',
			shouldRun: true,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if !tt.shouldRun {
				t.Skip("panic")
			}

			h, l := genIdentifier(tt.host)
			if h != tt.expectedH || l != tt.expectedL {
				t.Errorf("genIdentifier(%q) = (%c, %c),  (%c, %c)",
					tt.host, h, l, tt.expectedH, tt.expectedL)
			}
		})
	}
}

// TestGenIdentifier_EdgeCases genIdentifier
func TestGenIdentifier_EdgeCases(t *testing.T) {
	t.Run("", func(t *testing.T) {
		h, l := genIdentifier("1")
		if h != 0 || l != 0 {
			t.Errorf("(0,0), (%d,%d)", h, l)
		}
	})

	t.Run("", func(t *testing.T) {
		h, l := genIdentifier("")
		if h != 0 || l != 0 {
			t.Errorf("(0,0), (%d,%d)", h, l)
		}
	})

	t.Run("panic", func(t *testing.T) {
		defer func() {
			if r := recover(); r != nil {
				t.Errorf("panic: %v", r)
			}
		}()

		// panicpanic
		_, _ = genIdentifier("")
		_, _ = genIdentifier("1")
		_, _ = genIdentifier("ab")
	})
}

// TestGetOptimalTopCount
func TestGetOptimalTopCount(t *testing.T) {
	tests := []struct {
		name       string
		totalHosts int
		expected   int
	}{
		{"-10", 10, 3},
		{"-100", 100, 3},
		{"-256", 256, 3},
		{"-257", 257, 5},
		{"-1000", 1000, 5},
		{"-1001", 1001, 10},
		{"-10000", 10000, 10},
		{"-10001", 10001, 15},
		{"-50000", 50000, 15},
		{"-50001", 50001, 20},
		{"-100000", 100000, 20},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			result := getOptimalTopCount(tt.totalHosts)
			if result != tt.expected {
				t.Errorf("getOptimalTopCount(%d) = %d,  %d",
					tt.totalHosts, result, tt.expected)
			}
		})
	}
}

// TestIsContain
func TestIsContain(t *testing.T) {
	tests := []struct {
		name     string
		items    []string
		item     string
		expected bool
	}{
		{
			name:     "",
			items:    []string{"192.168.1.1", "192.168.1.2", "192.168.1.3"},
			item:     "192.168.1.2",
			expected: true,
		},
		{
			name:     "",
			items:    []string{"192.168.1.1", "192.168.1.2"},
			item:     "192.168.1.3",
			expected: false,
		},
		{
			name:     "",
			items:    []string{},
			item:     "192.168.1.1",
			expected: false,
		},
		{
			name:     "",
			items:    []string{"a", "b", ""},
			item:     "",
			expected: true,
		},
		{
			name:     "-",
			items:    []string{"192.168.1.1"},
			item:     "192.168.1.1",
			expected: true,
		},
		{
			name:     "-",
			items:    []string{"192.168.1.1"},
			item:     "192.168.1.2",
			expected: false,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			result := IsContain(tt.items, tt.item)
			if result != tt.expected {
				t.Errorf("IsContain() = %v,  %v", result, tt.expected)
			}
		})
	}
}

// TestExecCommandPing_Blacklist Ping
func TestExecCommandPing_Blacklist(t *testing.T) {
	dangerousInputs := []struct {
		name  string
		input string
	}{
		{"", "192.168.1.1; rm -rf /"},
		{"", "192.168.1.1 & whoami"},
		{"", "192.168.1.1 | cat /etc/passwd"},
		{"", "192.168.1.1`whoami`"},
		{"", "192.168.1.1$USER"},
		{"", "192.168.1.1\\nwhoami"},
		{"", "192.168.1.1'"},
		{"", "192.168.1.1%"},
		{"", "192.168.1.1\""},
		{"", "192.168.1.1\nwhoami"},
	}

	for _, tt := range dangerousInputs {
		t.Run(tt.name, func(t *testing.T) {
			result := ExecCommandPing(tt.input)
			if result {
				t.Errorf("ExecCommandPing(%q) = true, ", tt.input)
			}
		})
	}
}

// TestExecCommandPing_ValidInputs IP
func TestExecCommandPing_ValidInputs(t *testing.T) {
	validInputs := []string{
		"192.168.1.1",
		"10.0.0.1",
		"8.8.8.8",
		"255.255.255.255",
	}

	for _, input := range validInputs {
		t.Run(input, func(t *testing.T) {
			// ping
			// CIpanic
			_ = ExecCommandPing(input)
			//
			//
		})
	}
}

// TestArrayCountValueTop IP
func TestArrayCountValueTop(t *testing.T) {
	t.Run("C", func(t *testing.T) {
		ips := []string{
			"192.168.1.1",
			"192.168.1.2",
			"192.168.1.3",
			"192.168.2.1",
			"192.168.2.2",
			"10.0.0.1",
		}

		arrTop, arrLen := ArrayCountValueTop(ips, 2, false)

		if len(arrTop) != 2 {
			t.Errorf("2,  %d", len(arrTop))
		}

		//  192.168.1 (3IP)
		if arrTop[0] != "192.168.1" || arrLen[0] != 3 {
			t.Errorf(" 192.168.1(3),  %s(%d)", arrTop[0], arrLen[0])
		}

		//  192.168.2 (2IP)
		if arrTop[1] != "192.168.2" || arrLen[1] != 2 {
			t.Errorf(" 192.168.2(2),  %s(%d)", arrTop[1], arrLen[1])
		}
	})

	t.Run("B", func(t *testing.T) {
		ips := []string{
			"192.168.1.1",
			"192.168.2.1",
			"192.168.3.1",
			"10.0.1.1",
			"10.0.2.1",
		}

		arrTop, arrLen := ArrayCountValueTop(ips, 2, true)

		if len(arrTop) != 2 {
			t.Errorf("2B,  %d", len(arrTop))
		}

		//  192.168 (3IP)
		if arrTop[0] != "192.168" || arrLen[0] != 3 {
			t.Errorf(" 192.168(3),  %s(%d)", arrTop[0], arrLen[0])
		}
	})

	t.Run("", func(t *testing.T) {
		arrTop, arrLen := ArrayCountValueTop([]string{}, 5, false)

		if len(arrTop) != 0 || len(arrLen) != 0 {
			t.Error("")
		}
	})

	t.Run("", func(t *testing.T) {
		ips := []string{"192.168.1.1", "10.0.0.1"}

		arrTop, _ := ArrayCountValueTop(ips, 10, false)

		if len(arrTop) != 2 {
			t.Errorf("2102,  %d", len(arrTop))
		}
	})

	t.Run("IP-", func(t *testing.T) {
		ips := []string{
			"192.168.1.1",
			"invalid",
			"192.168",
			"192.168.1.2",
		}

		arrTop, arrLen := ArrayCountValueTop(ips, 1, false)

		// 2IP
		if len(arrTop) != 1 || arrLen[0] != 2 {
			t.Errorf("2IP,  %s(%d)", arrTop[0], arrLen[0])
		}
	})
}

// TestMakemsg ICMP
func TestMakemsg(t *testing.T) {
	t.Run("ICMP", func(t *testing.T) {
		msg := makemsg("192.168.1.1")

		if len(msg) != 40 {
			t.Errorf("ICMP40,  %d", len(msg))
		}

		// Type
		if msg[0] != 8 {
			t.Errorf("ICMP Type8(Echo Request),  %d", msg[0])
		}

		// Code
		if msg[1] != 0 {
			t.Errorf("ICMP Code0,  %d", msg[1])
		}

		//
		checksum := uint16(msg[2])<<8 | uint16(msg[3])
		if checksum == 0 {
			t.Error("ICMP0")
		}
	})

	t.Run("", func(t *testing.T) {
		msg1 := makemsg("192.168.1.1")
		msg2 := makemsg("10.0.0.1")

		// 4-5
		if msg1[4] == msg2[4] && msg1[5] == msg2[5] {
			t.Log("")
		}
	})
}

// TestWaitAdaptive
func TestWaitAdaptive(t *testing.T) {
	t.Run("-", func(t *testing.T) {
		hostslist := []string{"192.168.1.1", "192.168.1.2", "192.168.1.3"}
		aliveHosts := []string{"192.168.1.1", "192.168.1.2", "192.168.1.3"} //
		var mu sync.Mutex

		start := time.Now()
		waitAdaptive(hostslist, &aliveHosts, &mu)
		elapsed := time.Since(start)

		//  1  (~100ms)
		if elapsed > 200*time.Millisecond {
			t.Errorf(" %v", elapsed)
		}
	})

	t.Run("-", func(t *testing.T) {
		hostslist := make([]string, 10) // 10
		for i := range hostslist {
			hostslist[i] = fmt.Sprintf("192.168.1.%d", i+1)
		}
		aliveHosts := []string{} //
		var mu sync.Mutex

		start := time.Now()
		waitAdaptive(hostslist, &aliveHosts, &mu)
		elapsed := time.Since(start)

		// lastChangeTime = start
		//  minWait(1s) time.Since(lastChangeTime) >= 1s > stableThreshold(500ms)
		//  1s
		//  3s 2s
		if elapsed < 900*time.Millisecond || elapsed > 1300*time.Millisecond {
			t.Errorf(" 1s  %v", elapsed)
		}
	})

	t.Run("-", func(t *testing.T) {
		hostslist := make([]string, 100)
		for i := range hostslist {
			hostslist[i] = fmt.Sprintf("192.168.1.%d", i+1)
		}
		//  50%
		aliveHosts := make([]string, 50)
		for i := range aliveHosts {
			aliveHosts[i] = fmt.Sprintf("192.168.1.%d", i+1)
		}
		var mu sync.Mutex

		start := time.Now()
		waitAdaptive(hostslist, &aliveHosts, &mu)
		elapsed := time.Since(start)

		//  minWait + stableThreshold
		//  1.5s 3s
		if elapsed > 2*time.Second {
			t.Errorf(" %v", elapsed)
		}
	})

	t.Run("-", func(t *testing.T) {
		hostslist := make([]string, 10)
		for i := range hostslist {
			hostslist[i] = fmt.Sprintf("192.168.1.%d", i+1)
		}
		aliveHosts := []string{}
		var mu sync.Mutex

		//  200ms
		done := make(chan struct{})
		go func() {
			defer close(done)
			for i := 0; i < 10; i++ {
				time.Sleep(200 * time.Millisecond)
				mu.Lock()
				aliveHosts = append(aliveHosts, fmt.Sprintf("192.168.1.%d", i+1))
				mu.Unlock()
			}
		}()

		start := time.Now()
		waitAdaptive(hostslist, &aliveHosts, &mu)
		elapsed := time.Since(start)
		<-done //  goroutine

		// 10  * 200ms = 2s
		//  2s
		if elapsed < 1800*time.Millisecond || elapsed > 2500*time.Millisecond {
			t.Errorf(" %v", elapsed)
		}
	})
}

// BenchmarkWaitAdaptive
func BenchmarkWaitAdaptive(b *testing.B) {
	hostslist := make([]string, 100)
	for i := range hostslist {
		hostslist[i] = fmt.Sprintf("192.168.1.%d", i+1)
	}
	//
	aliveHosts := make([]string, 100)
	copy(aliveHosts, hostslist)
	var mu sync.Mutex

	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		waitAdaptive(hostslist, &aliveHosts, &mu)
	}
}

// BenchmarkCheckSum
func BenchmarkCheckSum(b *testing.B) {
	msg := make([]byte, 40)
	msg[0] = 8

	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		checkSum(msg)
	}
}

// BenchmarkArrayCountValueTop
func BenchmarkArrayCountValueTop(b *testing.B) {
	// 1000IP
	ips := make([]string, 1000)
	for i := 0; i < 1000; i++ {
		ips[i] = fmt.Sprintf("192.%d.%d.1", i/256, i%256)
	}

	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		ArrayCountValueTop(ips, 10, false)
	}
}

// TestArrayCountValueTop_Sorting
func TestArrayCountValueTop_Sorting(t *testing.T) {
	ips := []string{
		"192.168.1.1",                                              // 192.168.1: 1
		"10.0.0.1", "10.0.0.2", "10.0.0.3", "10.0.0.4", "10.0.0.5", // 10.0.0: 5
		"172.16.0.1", "172.16.0.2", "172.16.0.3", // 172.16.0: 3
	}

	arrTop, arrLen := ArrayCountValueTop(ips, 3, false)

	//
	if arrLen[0] < arrLen[1] || arrLen[1] < arrLen[2] {
		t.Errorf(": %v", arrLen)
	}

	//
	if arrTop[0] != "10.0.0" || arrLen[0] != 5 {
		t.Errorf(": %s(%d)", arrTop[0], arrLen[0])
	}
}
