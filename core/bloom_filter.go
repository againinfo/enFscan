package core

import (
	"hash/fnv"
)

// BloomFilter ICMP
type BloomFilter struct {
	bits []bool
	size uint32
	k    uint32 // hash
}

// NewBloomFilter
// size:
// falsePositiveRate: 0.011%
func NewBloomFilter(size int, falsePositiveRate float64) *BloomFilter {
	// bit: m = -n*ln(p) / (ln(2)^2)
	// m ≈ n * 10 for p=0.01
	m := uint32(size * 10)
	if m < 1024 {
		m = 1024 // 1KB
	}

	// hash: k = (m/n) * ln(2)
	// k ≈ 7 for p=0.01
	k := uint32(7)

	return &BloomFilter{
		bits: make([]bool, m),
		size: m,
		k:    k,
	}
}

// Add
func (bf *BloomFilter) Add(data string) {
	for i := uint32(0); i < bf.k; i++ {
		pos := bf.hash(data, i)
		bf.bits[pos] = true
	}
}

// Contains
// true
// false
func (bf *BloomFilter) Contains(data string) bool {
	for i := uint32(0); i < bf.k; i++ {
		pos := bf.hash(data, i)
		if !bf.bits[pos] {
			return false
		}
	}
	return true
}

// hash hash
func (bf *BloomFilter) hash(data string, seed uint32) uint32 {
	h := fnv.New32a()
	_, _ = h.Write([]byte(data))
	// seedhash
	for i := uint32(0); i < seed; i++ {
		_, _ = h.Write([]byte{byte(i)})
	}
	return h.Sum32() % bf.size
}
