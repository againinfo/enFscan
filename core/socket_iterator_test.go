package core

import (
	"fmt"
	"sync"
	"testing"
)

/*
socket_iterator_test.go - SocketIterator


1.  - IP
2.  - workerNext()
3.  -


- getterTotal-
-  -
*/

// TestSocketIterator_PortSprayOrder
//
// IP
// Port1[IP1,IP2,IP3] → Port2[IP1,IP2,IP3]
// IP1[Port1,Port2,Port3] → IP2[Port1,Port2,Port3]
func TestSocketIterator_PortSprayOrder(t *testing.T) {
	hosts := []string{"192.168.1.1", "192.168.1.2", "192.168.1.3"}
	ports := []int{80, 443}

	it := NewSocketIterator(hosts, ports, nil)

	// IP80IP443
	expected := []struct {
		host string
		port int
	}{
		{"192.168.1.1", 80},
		{"192.168.1.2", 80},
		{"192.168.1.3", 80},
		{"192.168.1.1", 443},
		{"192.168.1.2", 443},
		{"192.168.1.3", 443},
	}

	for i, exp := range expected {
		host, port, ok := it.Next()
		if !ok {
			t.Fatalf("%d", i+1)
		}
		if host != exp.host || port != exp.port {
			t.Errorf("%d:  %s:%d,  %s:%d",
				i+1, exp.host, exp.port, host, port)
		}
	}

	//
	_, _, ok := it.Next()
	if ok {
		t.Error("")
	}
}

// TestSocketIterator_ConcurrentSafety
//
// goroutineNext()
// 1.  - host:port
// 2.  -
func TestSocketIterator_ConcurrentSafety(t *testing.T) {
	//
	hosts := make([]string, 100)
	for i := range hosts {
		hosts[i] = fmt.Sprintf("192.168.1.%d", i+1)
	}
	ports := []int{22, 80, 443, 3306, 6379}

	it := NewSocketIterator(hosts, ports, nil)
	expectedTotal := len(hosts) * len(ports)

	//
	results := make(map[string]int)
	var mu sync.Mutex
	var wg sync.WaitGroup

	// 10worker
	workers := 10
	for i := 0; i < workers; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for {
				host, port, ok := it.Next()
				if !ok {
					return
				}
				key := fmt.Sprintf("%s:%d", host, port)
				mu.Lock()
				results[key]++
				mu.Unlock()
			}
		}()
	}

	wg.Wait()

	//
	if len(results) != expectedTotal {
		t.Errorf(":  %d ,  %d", expectedTotal, len(results))
	}

	//
	for key, count := range results {
		if count != 1 {
			t.Errorf(": %s  %d ", key, count)
		}
	}
}

// TestSocketIterator_ExcludePorts
func TestSocketIterator_ExcludePorts(t *testing.T) {
	hosts := []string{"192.168.1.1"}
	ports := []int{22, 80, 443, 3306}
	exclude := map[int]struct{}{
		80:   {},
		3306: {},
	}

	it := NewSocketIterator(hosts, ports, exclude)

	// 22443443(2)  22(3)
	var gotPorts []int
	for {
		_, port, ok := it.Next()
		if !ok {
			break
		}
		gotPorts = append(gotPorts, port)
	}

	if len(gotPorts) != 2 {
		t.Fatalf("2,  %d", len(gotPorts))
	}
	// 44322443
	if gotPorts[0] != 443 || gotPorts[1] != 22 {
		t.Errorf(" [443, 22] (),  %v", gotPorts)
	}

	// Total
	if it.Total() != 2 {
		t.Errorf("Total() 2,  %d", it.Total())
	}
}

// TestSocketIterator_EmptyInputs
func TestSocketIterator_EmptyInputs(t *testing.T) {
	t.Run("hosts", func(t *testing.T) {
		it := NewSocketIterator(nil, []int{80}, nil)
		_, _, ok := it.Next()
		if ok {
			t.Error("hostsfalse")
		}
		if it.Total() != 0 {
			t.Errorf("Total() 0,  %d", it.Total())
		}
	})

	t.Run("ports", func(t *testing.T) {
		it := NewSocketIterator([]string{"192.168.1.1"}, nil, nil)
		_, _, ok := it.Next()
		if ok {
			t.Error("portsfalse")
		}
	})

	t.Run("", func(t *testing.T) {
		exclude := map[int]struct{}{80: {}, 443: {}}
		it := NewSocketIterator([]string{"192.168.1.1"}, []int{80, 443}, exclude)
		_, _, ok := it.Next()
		if ok {
			t.Error("false")
		}
	})
}

// TestSocketIterator_PortPrioritySort
// 80, 443, 22
func TestSocketIterator_PortPrioritySort(t *testing.T) {
	hosts := []string{"192.168.1.1"}
	//
	ports := []int{9999, 22, 8888, 80, 7777, 443, 3389, 1234}

	it := NewSocketIterator(hosts, ports, nil)

	var gotPorts []int
	for {
		_, port, ok := it.Next()
		if !ok {
			break
		}
		gotPorts = append(gotPorts, port)
	}

	//
	// 80(1), 443(2), 22(3), 3389(4),  1234, 7777, 8888, 9999
	expected := []int{80, 443, 22, 3389, 1234, 7777, 8888, 9999}

	if len(gotPorts) != len(expected) {
		t.Fatalf(":  %d,  %d", len(expected), len(gotPorts))
	}

	for i, exp := range expected {
		if gotPorts[i] != exp {
			t.Errorf("%d:  %d,  %d\n: %v", i, exp, gotPorts[i], gotPorts)
			break
		}
	}
}

// TestSocketIterator_SingleElements
func TestSocketIterator_SingleElements(t *testing.T) {
	t.Run("IP", func(t *testing.T) {
		it := NewSocketIterator([]string{"10.0.0.1"}, []int{8080}, nil)

		host, port, ok := it.Next()
		if !ok || host != "10.0.0.1" || port != 8080 {
			t.Errorf(" 10.0.0.1:8080,  %s:%d, ok=%v", host, port, ok)
		}

		_, _, ok = it.Next()
		if ok {
			t.Error("")
		}
	})
}
