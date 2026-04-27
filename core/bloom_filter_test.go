package core

import (
	"fmt"
	"testing"
)

/*
bloom_filter_test.go - BloomFilter


1.  - AddContainstruefalse
2.  - (1%)
3.  - ICMP


-
-
*/

// TestBloomFilter_BasicCorrectness
func TestBloomFilter_BasicCorrectness(t *testing.T) {
	bf := NewBloomFilter(1000, 0.01)

	//
	testData := []string{
		"192.168.1.1",
		"10.0.0.1",
		"172.16.0.1",
	}

	for _, data := range testData {
		bf.Add(data)
	}

	for _, data := range testData {
		if !bf.Contains(data) {
			t.Errorf(" %s  true", data)
		}
	}

	// false
	notAdded := []string{
		"8.8.8.8",
		"1.1.1.1",
		"255.255.255.255",
	}

	falsePositives := 0
	for _, data := range notAdded {
		if bf.Contains(data) {
			falsePositives++
		}
	}

	// 3<0.0001%
	if falsePositives == len(notAdded) {
		t.Error("true")
	}
}

// TestBloomFilter_FalsePositiveRate
//
//	n=10000, p=0.01
//	0.5% - 2%
func TestBloomFilter_FalsePositiveRate(t *testing.T) {
	n := 10000 //
	bf := NewBloomFilter(n, 0.01)

	// n
	for i := 0; i < n; i++ {
		bf.Add(fmt.Sprintf("added_%d", i))
	}

	// n
	falsePositives := 0
	testCount := n
	for i := 0; i < testCount; i++ {
		if bf.Contains(fmt.Sprintf("not_added_%d", i)) {
			falsePositives++
		}
	}

	actualRate := float64(falsePositives) / float64(testCount)

	// 0.1% - 3%
	if actualRate > 0.03 {
		t.Errorf(": %.2f%% ( < 3%%)", actualRate*100)
	}

	t.Logf(": %.2f%% (%d/%d)", actualRate*100, falsePositives, testCount)
}

// TestBloomFilter_LargeScale
//
// ICMP100IP
func TestBloomFilter_LargeScale(t *testing.T) {
	if testing.Short() {
		t.Skip("")
	}

	n := 1000000 // 100
	bf := NewBloomFilter(n, 0.01)

	// 100
	for i := 0; i < n; i++ {
		bf.Add(fmt.Sprintf("192.168.%d.%d", i/256, i%256))
	}

	//
	sampleSize := 1000
	for i := 0; i < sampleSize; i++ {
		idx := i * (n / sampleSize)
		data := fmt.Sprintf("192.168.%d.%d", idx/256, idx%256)
		if !bf.Contains(data) {
			t.Errorf(" %s  false", data)
		}
	}

	//
	falsePositives := 0
	for i := 0; i < sampleSize; i++ {
		if bf.Contains(fmt.Sprintf("10.%d.%d.%d", i/65536, (i/256)%256, i%256)) {
			falsePositives++
		}
	}

	actualRate := float64(falsePositives) / float64(sampleSize)
	if actualRate > 0.03 {
		t.Errorf(": %.2f%%", actualRate*100)
	}

	t.Logf("100: %.2f%%", actualRate*100)
}

// TestBloomFilter_NoFalseNegative
//
// true
func TestBloomFilter_NoFalseNegative(t *testing.T) {
	bf := NewBloomFilter(10000, 0.01)

	// 5000
	added := make([]string, 5000)
	for i := range added {
		added[i] = fmt.Sprintf("element_%d", i)
		bf.Add(added[i])
	}

	//
	for _, data := range added {
		if !bf.Contains(data) {
			t.Fatalf(" %s  false", data)
		}
	}
}

// TestBloomFilter_EmptyFilter
func TestBloomFilter_EmptyFilter(t *testing.T) {
	bf := NewBloomFilter(100, 0.01)

	// false
	testCases := []string{"anything", "192.168.1.1", ""}
	for _, tc := range testCases {
		if bf.Contains(tc) {
			t.Errorf(" %q  true", tc)
		}
	}
}
