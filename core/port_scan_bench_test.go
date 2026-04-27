package core

import (
	"net"
	"testing"
	"time"
)

// BenchmarkTCPDial  TCP
func BenchmarkTCPDial(b *testing.B) {
	//
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		b.Skip("")
	}
	defer listener.Close()

	addr := listener.Addr().String()

	//
	go func() {
		for {
			conn, err := listener.Accept()
			if err != nil {
				return
			}
			conn.Close()
		}
	}()

	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		conn, err := net.DialTimeout("tcp", addr, 3*time.Second)
		if err == nil {
			conn.Close()
		}
	}
}

// BenchmarkResultCollectorAdd
func BenchmarkResultCollectorAdd(b *testing.B) {
	collector := &resultCollector{}

	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		collector.Add("192.168.1.1:80")
	}
}

// BenchmarkResultCollectorAddParallel
func BenchmarkResultCollectorAddParallel(b *testing.B) {
	collector := &resultCollector{}

	b.ResetTimer()
	b.RunParallel(func(pb *testing.PB) {
		for pb.Next() {
			collector.Add("192.168.1.1:80")
		}
	})
}

// BenchmarkResultCollectorGetAll
func BenchmarkResultCollectorGetAll(b *testing.B) {
	collector := &resultCollector{}
	//
	for i := 0; i < 1000; i++ {
		collector.Add("192.168.1.1:80")
	}

	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		_ = collector.GetAll()
	}
}

// BenchmarkFailedPortCollectorAdd
func BenchmarkFailedPortCollectorAdd(b *testing.B) {
	collector := &failedPortCollector{}

	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		collector.Add("192.168.1.1", 80, "192.168.1.1:80")
	}
}
