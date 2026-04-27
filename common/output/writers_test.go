package output

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"
)

/*
writers_test.go -

TXTWriter, JSONWriter, CSVWriter

  -
  -
  -

"
"
*/

// =============================================================================
//
// =============================================================================

// createTestDir
func createTestDir(t *testing.T) string {
	t.Helper()
	return t.TempDir()
}

// readFileContent
func readFileContent(t *testing.T, filePath string) string {
	t.Helper()

	content, err := os.ReadFile(filePath)
	if err != nil {
		t.Fatalf(": %v", err)
	}

	return string(content)
}

// createTestResult
func createTestResult(resultType ResultType, target, status string, details map[string]interface{}) *ScanResult {
	return &ScanResult{
		Time:    time.Date(2024, 10, 3, 12, 0, 0, 0, time.UTC),
		Type:    resultType,
		Target:  target,
		Status:  status,
		Details: details,
	}
}

// =============================================================================
// TXTWriter -
// =============================================================================

// TestTXTWriter_BasicWrite
//
// ScanResult →  →  →
//
// TXTWriter
// - Write()
// - Close()
func TestTXTWriter_BasicWrite(t *testing.T) {
	//
	dir := createTestDir(t)
	filePath := filepath.Join(dir, "test_basic.txt")

	// writer
	writer, err := NewTXTWriter(filePath)
	if err != nil {
		t.Fatalf("TXTWriter: %v", err)
	}
	defer func() { _ = writer.Close() }()

	// TXT
	if err := writer.WriteHeader(); err != nil {
		t.Errorf("WriteHeader(): %v", err)
	}

	//
	result := createTestResult(
		TypeHost,
		"192.168.1.1:80",
		"OPEN",
		map[string]interface{}{
			"service": "http",
			"version": "nginx/1.18",
		},
	)

	//
	if err := writer.Write(result); err != nil {
		t.Fatalf("Write(): %v", err)
	}

	// writer
	if err := writer.Close(); err != nil {
		t.Fatalf("Close(): %v", err)
	}

	//
	content := readFileContent(t, filePath)

	//
	if content == "" {
		t.Fatal("")
	}

	// TXTWriter
	if !strings.Contains(content, "# =====  =====") {
		t.Errorf("\n: %s", content)
	}

	//
	if !strings.Contains(content, "192.168.1.1:80") {
		t.Errorf("\n: %s", content)
	}

	//
	if !strings.HasSuffix(content, "\n") {
		t.Error("")
	}

	t.Logf("✓ \n  : %s", strings.TrimSpace(content))
}

// TestTXTWriter_EmptyDetails Details
//
// Detailsnil
// TXTWriter +
func TestTXTWriter_EmptyDetails(t *testing.T) {
	dir := createTestDir(t)

	tests := []struct {
		name    string
		details map[string]interface{}
	}{
		{
			name:    "nil Details",
			details: nil,
		},
		{
			name:    "empty Details",
			details: map[string]interface{}{},
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			filePath := filepath.Join(dir, tt.name+".txt")
			writer, err := NewTXTWriter(filePath)
			if err != nil {
				t.Fatalf("writer: %v", err)
			}
			defer func() { _ = writer.Close() }()

			result := createTestResult(TypePort, "192.168.1.1:22", "OPEN", tt.details)

			if err := writer.Write(result); err != nil {
				t.Fatalf("Write(): %v", err)
			}

			if err := writer.Close(); err != nil {
				t.Fatalf("Close(): %v", err)
			}

			content := readFileContent(t, filePath)

			//
			if !strings.Contains(content, "# =====  =====") {
				t.Errorf("\n: %s", content)
			}

			//
			if !strings.Contains(content, "192.168.1.1:22") {
				t.Errorf("\n: %s", content)
			}

			t.Logf("✓ %s ", tt.name)
		})
	}
}

// TestTXTWriter_MultipleWrites
//
// TXTWriter
func TestTXTWriter_MultipleWrites(t *testing.T) {
	dir := createTestDir(t)
	filePath := filepath.Join(dir, "test_multiple.txt")

	writer, err := NewTXTWriter(filePath)
	if err != nil {
		t.Fatalf("writer: %v", err)
	}
	defer func() { _ = writer.Close() }()

	//
	results := []*ScanResult{
		createTestResult(TypeHost, "192.168.1.1", "ALIVE", nil),
		createTestResult(TypePort, "192.168.1.1:80", "OPEN", map[string]interface{}{"service": "http"}),
		createTestResult(TypePort, "192.168.1.1:443", "OPEN", map[string]interface{}{"service": "https"}),
		createTestResult(TypeVuln, "192.168.1.1", "CVE-2024-1234", map[string]interface{}{"severity": "high"}),
	}

	for _, result := range results {
		if err := writer.Write(result); err != nil {
			t.Fatalf("Write(): %v", err)
		}
	}

	if err := writer.Close(); err != nil {
		t.Fatalf("Close(): %v", err)
	}

	content := readFileContent(t, filePath)

	//
	expectedPrefixes := []string{
		"# =====  =====",
		"# =====  =====",
		"# =====  =====",
	}
	for _, prefix := range expectedPrefixes {
		if !strings.Contains(content, prefix) {
			t.Errorf(": %s\n: %s", prefix, content)
		}
	}

	//
	expectedTargets := []string{"192.168.1.1", "192.168.1.1:80", "192.168.1.1:443"}
	for _, target := range expectedTargets {
		if !strings.Contains(content, target) {
			t.Errorf(": %s", target)
		}
	}

	t.Logf("✓ %d", len(results))
}

// TestTXTWriter_GetFormat
func TestTXTWriter_GetFormat(t *testing.T) {
	dir := createTestDir(t)
	filePath := filepath.Join(dir, "test_format.txt")

	writer, err := NewTXTWriter(filePath)
	if err != nil {
		t.Fatalf("writer: %v", err)
	}
	defer func() { _ = writer.Close() }()

	format := writer.GetFormat()
	if format != FormatTXT {
		t.Errorf("GetFormat() = %v, want %v", format, FormatTXT)
	}
}

// =============================================================================
// TXTWriter -
// =============================================================================

// TestTXTWriter_NilResult  nil result
//
//	nil
func TestTXTWriter_NilResult(t *testing.T) {
	dir := createTestDir(t)
	filePath := filepath.Join(dir, "test_nil.txt")

	writer, err := NewTXTWriter(filePath)
	if err != nil {
		t.Fatalf("writer: %v", err)
	}
	defer func() { _ = writer.Close() }()

	//  nil result  panic
	err = writer.Write(nil)
	if err == nil {
		t.Fatal("Write(nil) ")
	}

	//
	expectedMsg := "result cannot be nil"
	if !strings.Contains(err.Error(), expectedMsg) {
		t.Errorf(" = %q,  %q", err.Error(), expectedMsg)
	}

	//
	if err := writer.Close(); err != nil {
		t.Fatalf("Close(): %v", err)
	}

	content := readFileContent(t, filePath)
	if content != "" {
		t.Errorf("nil result : %s", content)
	}

	t.Logf("✓ nil result  panic")
}

// TestTXTWriter_ClosedWriter
//
//	writer
func TestTXTWriter_ClosedWriter(t *testing.T) {
	dir := createTestDir(t)
	filePath := filepath.Join(dir, "test_closed.txt")

	writer, err := NewTXTWriter(filePath)
	if err != nil {
		t.Fatalf("writer: %v", err)
	}

	//  writer
	if closeErr := writer.Close(); closeErr != nil {
		t.Fatalf("Close(): %v", closeErr)
	}

	//  writer
	result := createTestResult(TypeHost, "192.168.1.1", "ALIVE", nil)
	err = writer.Write(result)

	if err == nil {
		t.Fatal("writer")
	}

	//
	expectedMsg := "writer is closed"
	if !strings.Contains(err.Error(), expectedMsg) {
		t.Errorf(" = %q,  %q", err.Error(), expectedMsg)
	}

	t.Logf("✓ writer")
}

// TestTXTWriter_DetailsOrder
//
// TXTWriter
func TestTXTWriter_DetailsOrder(t *testing.T) {
	dir := createTestDir(t)
	filePath := filepath.Join(dir, "test_order.txt")

	writer, err := NewTXTWriter(filePath)
	if err != nil {
		t.Fatalf("writer: %v", err)
	}
	defer func() { _ = writer.Close() }()

	//  Details
	result := createTestResult(
		TypeVuln,
		"192.168.1.1",
		"VULNERABLE",
		map[string]interface{}{
			"zebra":    "last",
			"apple":    "first",
			"middle":   "mid",
			"banana":   "second",
			"critical": true,
		},
	)

	// TXTWriter
	for i := 0; i < 3; i++ {
		if err := writer.Write(result); err != nil {
			t.Fatalf("Write(): %v", err)
		}
	}

	if err := writer.Close(); err != nil {
		t.Fatalf("Close(): %v", err)
	}

	content := readFileContent(t, filePath)

	//
	if !strings.Contains(content, "# =====  =====") {
		t.Errorf("\n: %s", content)
	}

	//
	if !strings.Contains(content, "192.168.1.1") {
		t.Errorf("\n: %s", content)
	}

	// Write
	//
	count := strings.Count(content, "192.168.1.1")
	//
	if count > 3 {
		t.Logf("%d", count)
	}

	t.Logf("✓ \n  : %s", strings.TrimSpace(content))
}

// =============================================================================
// TXTWriter - P0
// =============================================================================

// TestTXTWriter_SpecialCharacters
//
// TXTWriter
func TestTXTWriter_SpecialCharacters(t *testing.T) {
	dir := createTestDir(t)

	tests := []struct {
		name          string
		target        string
		status        string
		details       map[string]interface{}
		shouldContain []string //
		description   string
	}{
		{
			name:   "",
			target: "192.168.1.1\n:80",
			status: "OPEN",
			details: map[string]interface{}{
				"service": "http",
			},
			shouldContain: []string{"192.168.1.1"},
			description:   "",
		},
		{
			name:   "",
			target: "192.168.1.1:443",
			status: "OPEN\tSSL",
			details: map[string]interface{}{
				"protocol": "https",
			},
			shouldContain: []string{"192.168.1.1:443"},
			description:   "",
		},
		{
			name:   "Details",
			target: "example.com",
			status: "VULNERABLE",
			details: map[string]interface{}{
				"payload": "'; DROP TABLE users--",
				"newline": "line1\nline2",
				"quote":   `test"value'mixed`,
			},
			shouldContain: []string{"example.com"},
			description:   "SQL",
		},
		{
			name:   "",
			target: "192.168.1.1",
			status: "test\r\nstatus",
			details: map[string]interface{}{
				"data": "value1\r\nvalue2",
			},
			shouldContain: []string{"192.168.1.1"},
			description:   "Windows",
		},
		{
			name:   "Unicode",
			target: ".com",
			status: "✓",
			details: map[string]interface{}{
				"emoji":   "🔥💀",
				"chinese": "",
			},
			shouldContain: []string{".com"},
			description:   "Unicode",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			filePath := filepath.Join(dir, tt.name+".txt")
			writer, err := NewTXTWriter(filePath)
			if err != nil {
				t.Fatalf("writer: %v", err)
			}
			defer func() { _ = writer.Close() }()

			result := createTestResult(TypePort, tt.target, tt.status, tt.details)

			// panic
			if err := writer.Write(result); err != nil {
				t.Fatalf("Write(): %v", err)
			}

			if err := writer.Close(); err != nil {
				t.Fatalf("Close(): %v", err)
			}

			content := readFileContent(t, filePath)

			//
			if content == "" {
				t.Error("")
			}

			//
			if !strings.Contains(content, "# =====  =====") {
				t.Errorf("\n: %s", content)
			}

			//
			for _, s := range tt.shouldContain {
				if !strings.Contains(content, s) {
					t.Errorf(" %q\n%s\n: %s",
						s, tt.description, content)
				}
			}

			//
			if !strings.HasSuffix(content, "\n") {
				t.Error("")
			}

			t.Logf("✓ %s\n  : %s", tt.description, strings.TrimSpace(content))
		})
	}
}

// TestTXTWriter_EmptyFields
//
// TXTWriter
func TestTXTWriter_EmptyFields(t *testing.T) {
	dir := createTestDir(t)

	tests := []struct {
		name   string
		target string
		status string
	}{
		{
			name:   "",
			target: "",
			status: "UNKNOWN",
		},
		{
			name:   "",
			target: "192.168.1.1",
			status: "",
		},
		{
			name:   "",
			target: "",
			status: "",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			filePath := filepath.Join(dir, tt.name+".txt")
			writer, err := NewTXTWriter(filePath)
			if err != nil {
				t.Fatalf("writer: %v", err)
			}
			defer func() { _ = writer.Close() }()

			result := createTestResult(TypeHost, tt.target, tt.status, nil)

			// panic
			if err := writer.Write(result); err != nil {
				t.Fatalf("Write(): %v", err)
			}

			if err := writer.Close(); err != nil {
				t.Fatalf("Close(): %v", err)
			}

			content := readFileContent(t, filePath)

			//
			if content == "" {
				t.Error("")
			}

			//
			if !strings.Contains(content, "# =====  =====") {
				t.Errorf("\n: %s", content)
			}

			t.Logf("✓ %s \n  : %s", tt.name, strings.TrimSpace(content))
		})
	}
}

// =============================================================================
// TXTWriter - P0
// =============================================================================

// TestTXTWriter_ConcurrentWrite
//
// goroutinepanic
// TXTWriter
func TestTXTWriter_ConcurrentWrite(t *testing.T) {
	dir := createTestDir(t)
	filePath := filepath.Join(dir, "test_concurrent.txt")

	writer, err := NewTXTWriter(filePath)
	if err != nil {
		t.Fatalf("writer: %v", err)
	}
	defer func() { _ = writer.Close() }()

	//
	numGoroutines := 100
	writesPerGoroutine := 10

	// WaitGroupgoroutine
	var wg sync.WaitGroup
	wg.Add(numGoroutines)

	// channel
	errChan := make(chan error, numGoroutines)

	// goroutine
	for i := 0; i < numGoroutines; i++ {
		go func(id int) {
			defer wg.Done()

			for j := 0; j < writesPerGoroutine; j++ {
				result := createTestResult(
					TypePort,
					fmt.Sprintf("192.168.1.%d:%d", id, j),
					"OPEN",
					map[string]interface{}{
						"goroutine": id,
						"sequence":  j,
					},
				)

				if err := writer.Write(result); err != nil {
					errChan <- fmt.Errorf("goroutine %d: %w", id, err)
					return
				}
			}
		}(i)
	}

	// goroutine
	wg.Wait()
	close(errChan)

	//
	for err := range errChan {
		t.Errorf(": %v", err)
	}

	// writer
	if err := writer.Close(); err != nil {
		t.Fatalf("Close(): %v", err)
	}

	//
	content := readFileContent(t, filePath)

	//
	if content == "" {
		t.Fatal("")
	}

	//
	if !strings.Contains(content, "# =====  =====") {
		t.Errorf("")
	}

	//
	if !strings.Contains(content, "192.168.1.") {
		t.Errorf("IP")
	}

	lines := strings.Split(strings.TrimSpace(content), "\n")
	t.Logf("✓ %dgoroutine%d%d",
		numGoroutines, writesPerGoroutine, len(lines))
}

// TestTXTWriter_ConcurrentWriteAndClose
//
// writerpanic
// TXTWriter
func TestTXTWriter_ConcurrentWriteAndClose(t *testing.T) {
	dir := createTestDir(t)
	filePath := filepath.Join(dir, "test_write_close.txt")

	writer, err := NewTXTWriter(filePath)
	if err != nil {
		t.Fatalf("writer: %v", err)
	}

	// goroutine
	numGoroutines := 50
	stopChan := make(chan struct{})
	var wg sync.WaitGroup
	wg.Add(numGoroutines)

	writeCount := 0
	errorCount := 0
	var countMu sync.Mutex

	for i := 0; i < numGoroutines; i++ {
		go func(id int) {
			defer wg.Done()

			for j := 0; ; j++ {
				select {
				case <-stopChan:
					return
				default:
					result := createTestResult(
						TypeHost,
						fmt.Sprintf("192.168.%d.%d", id, j),
						"ALIVE",
						nil,
					)

					err := writer.Write(result)
					countMu.Lock()
					if err != nil {
						//
						if strings.Contains(err.Error(), "writer is closed") {
							errorCount++
						} else {
							t.Errorf(": %v", err)
						}
					} else {
						writeCount++
					}
					countMu.Unlock()

					// goroutine
					time.Sleep(time.Microsecond)
				}
			}
		}(i)
	}

	// goroutine
	time.Sleep(50 * time.Millisecond)

	// writergoroutine
	closeErr := writer.Close()
	if closeErr != nil {
		t.Errorf("Close(): %v", closeErr)
	}

	// goroutine
	close(stopChan)
	wg.Wait()

	//
	if writeCount == 0 {
		t.Error("")
	}

	//
	if errorCount == 0 {
		t.Error("")
	}

	//
	content := readFileContent(t, filePath)

	//
	if content == "" {
		t.Fatal("")
	}

	//
	if !strings.Contains(content, "# =====  =====") {
		t.Errorf("")
	}

	lines := strings.Split(strings.TrimSpace(content), "\n")
	t.Logf("✓ ")
	t.Logf("  : %d", writeCount)
	t.Logf("  : %d", errorCount)
	t.Logf("  : %d", len(lines))
}

// TestTXTWriter_RaceDetector race detector
//
// : go test -race -run TestTXTWriter_RaceDetector
func TestTXTWriter_RaceDetector(t *testing.T) {
	dir := createTestDir(t)
	filePath := filepath.Join(dir, "test_race.txt")

	writer, err := NewTXTWriter(filePath)
	if err != nil {
		t.Fatalf("writer: %v", err)
	}
	defer func() { _ = writer.Close() }()

	//
	var wg sync.WaitGroup
	wg.Add(3)

	// Goroutine 1:
	go func() {
		defer wg.Done()
		for i := 0; i < 100; i++ {
			result := createTestResult(
				TypePort,
				fmt.Sprintf("192.168.1.%d:80", i),
				"OPEN",
				map[string]interface{}{"index": i},
			)
			_ = writer.Write(result)
		}
	}()

	// Goroutine 2:
	go func() {
		defer wg.Done()
		for i := 0; i < 100; i++ {
			_ = writer.Flush()
			time.Sleep(time.Microsecond)
		}
	}()

	// Goroutine 3: closed
	go func() {
		defer wg.Done()
		for i := 0; i < 100; i++ {
			_ = writer.GetFormat()
			time.Sleep(time.Microsecond)
		}
	}()

	wg.Wait()

	t.Logf("✓ Race detector  go test -race ")
}

// =============================================================================
// JSONWriter -
// =============================================================================

// TestJSONWriter_BasicWrite JSON
//
// JSONWriter
// - Write()
// - Close() JSONsummary
func TestJSONWriter_BasicWrite(t *testing.T) {
	dir := createTestDir(t)
	filePath := filepath.Join(dir, "test.json")

	writer, err := NewJSONWriter(filePath)
	if err != nil {
		t.Fatalf("JSONWriter: %v", err)
	}
	defer func() { _ = writer.Close() }()

	//
	if err := writer.WriteHeader(); err != nil {
		t.Fatalf(": %v", err)
	}

	// Port
	result := createTestResult(TypePort, "192.168.1.1:80", "OPEN", nil)
	if err := writer.Write(result); err != nil {
		t.Fatalf(": %v", err)
	}

	//
	if err := writer.Close(); err != nil {
		t.Fatalf("writer: %v", err)
	}

	// JSON
	content := readFileContent(t, filePath)

	// JSONOutput
	var output JSONOutput
	if err := json.Unmarshal([]byte(content), &output); err != nil {
		t.Fatalf("JSON: %v, : %s", err, content)
	}

	// summary
	if output.Summary.TotalPorts != 1 {
		t.Errorf("TotalPorts1%d", output.Summary.TotalPorts)
	}

	// ports
	if len(output.Ports) != 1 {
		t.Fatalf("Ports1%d", len(output.Ports))
	}
	if output.Ports[0].Target != "192.168.1.1:80" {
		t.Error("target")
	}
	if output.Ports[0].Status != "OPEN" {
		t.Error("status")
	}

	t.Logf("✓ JSON")
}

// TestJSONWriter_MultipleWrites JSON
func TestJSONWriter_MultipleWrites(t *testing.T) {
	dir := createTestDir(t)
	filePath := filepath.Join(dir, "test.json")

	writer, err := NewJSONWriter(filePath)
	if err != nil {
		t.Fatalf("JSONWriter: %v", err)
	}
	defer func() { _ = writer.Close() }()

	_ = writer.WriteHeader()

	// 3Port
	for i := 1; i <= 3; i++ {
		result := createTestResult(
			TypePort,
			fmt.Sprintf("192.168.1.%d:80", i),
			"OPEN",
			map[string]interface{}{"index": i},
		)
		if err := writer.Write(result); err != nil {
			t.Fatalf("%d: %v", i, err)
		}
	}

	writer.Close()

	// JSON
	content := readFileContent(t, filePath)
	var output JSONOutput
	if err := json.Unmarshal([]byte(content), &output); err != nil {
		t.Fatalf("JSON: %v", err)
	}

	// summary
	if output.Summary.TotalPorts != 3 {
		t.Errorf("TotalPorts3%d", output.Summary.TotalPorts)
	}

	// ports
	if len(output.Ports) != 3 {
		t.Fatalf("Ports3%d", len(output.Ports))
	}

	//
	for i, port := range output.Ports {
		expectedTarget := fmt.Sprintf("192.168.1.%d:80", i+1)
		if port.Target != expectedTarget {
			t.Errorf("%dtarget%s%s", i+1, expectedTarget, port.Target)
		}
	}

	t.Logf("✓ JSON")
}

// TestJSONWriter_ErrorHandling JSON
func TestJSONWriter_ErrorHandling(t *testing.T) {
	t.Run("nil result", func(t *testing.T) {
		dir := createTestDir(t)
		filePath := filepath.Join(dir, "test.json")

		writer, _ := NewJSONWriter(filePath)
		defer func() { _ = writer.Close() }()

		_ = writer.WriteHeader()

		// nil result
		err := writer.Write(nil)
		if err == nil {
			t.Error("nil result")
		}
		if !strings.Contains(err.Error(), "cannot be nil") {
			t.Errorf(": %v", err)
		}
	})

	t.Run("closed writer", func(t *testing.T) {
		dir := createTestDir(t)
		filePath := filepath.Join(dir, "test.json")

		writer, _ := NewJSONWriter(filePath)
		writer.Close()

		//
		result := createTestResult(TypePort, "test", "test", nil)
		err := writer.Write(result)
		if err == nil {
			t.Error("")
		}
	})
}

// =============================================================================
// CSVWriter -
// =============================================================================

// TestCSVWriter_BasicWrite CSV
//
// CSVWriter
// - # Ports, # Hosts
// -
func TestCSVWriter_BasicWrite(t *testing.T) {
	dir := createTestDir(t)
	filePath := filepath.Join(dir, "test.csv")

	writer, err := NewCSVWriter(filePath)
	if err != nil {
		t.Fatalf("CSVWriter: %v", err)
	}
	defer func() { _ = writer.Close() }()

	//
	if err := writer.WriteHeader(); err != nil {
		t.Fatalf(": %v", err)
	}

	// Port
	result := createTestResult(TypePort, "192.168.1.1:80", "OPEN", map[string]interface{}{"port": 80})
	if err := writer.Write(result); err != nil {
		t.Fatalf(": %v", err)
	}

	//
	if err := writer.Close(); err != nil {
		t.Fatalf("writer: %v", err)
	}

	//
	content := readFileContent(t, filePath)

	// Ports
	if !strings.Contains(content, "# Ports") {
		t.Error("CSV '# Ports' ")
	}

	// Ports
	if !strings.Contains(content, "Target") {
		t.Error("CSV 'Target' ")
	}

	//
	if !strings.Contains(content, "192.168.1.1:80") {
		t.Error("CSVtarget")
	}

	t.Logf("✓ CSV")
}

// TestCSVWriter_MultipleWrites CSV
func TestCSVWriter_MultipleWrites(t *testing.T) {
	dir := createTestDir(t)
	filePath := filepath.Join(dir, "test.csv")

	writer, err := NewCSVWriter(filePath)
	if err != nil {
		t.Fatalf("CSVWriter: %v", err)
	}
	defer func() { _ = writer.Close() }()

	_ = writer.WriteHeader()

	// 5Port
	for i := 1; i <= 5; i++ {
		result := createTestResult(
			TypePort,
			fmt.Sprintf("192.168.1.%d:80", i),
			"OPEN",
			map[string]interface{}{
				"port":  80,
				"index": i,
			},
		)
		if err := writer.Write(result); err != nil {
			t.Fatalf("%d: %v", i, err)
		}
	}

	writer.Close()

	content := readFileContent(t, filePath)

	//
	if !strings.Contains(content, "# Ports") {
		t.Error("CSV '# Ports' ")
	}

	//
	for i := 1; i <= 5; i++ {
		target := fmt.Sprintf("192.168.1.%d:80", i)
		if !strings.Contains(content, target) {
			t.Errorf("CSV%d: %s", i, target)
		}
	}

	t.Logf("✓ CSV")
}

// TestCSVWriter_ErrorHandling CSV
func TestCSVWriter_ErrorHandling(t *testing.T) {
	t.Run("nil result", func(t *testing.T) {
		dir := createTestDir(t)
		filePath := filepath.Join(dir, "test.csv")

		writer, _ := NewCSVWriter(filePath)
		defer func() { _ = writer.Close() }()

		_ = writer.WriteHeader()

		// nil result
		err := writer.Write(nil)
		if err == nil {
			t.Error("nil result")
		}
		if !strings.Contains(err.Error(), "cannot be nil") {
			t.Errorf(": %v", err)
		}
	})

	t.Run("closed writer", func(t *testing.T) {
		dir := createTestDir(t)
		filePath := filepath.Join(dir, "test.csv")

		writer, _ := NewCSVWriter(filePath)
		writer.Close()

		//
		result := createTestResult(TypePort, "test", "test", nil)
		err := writer.Write(result)
		if err == nil {
			t.Error("")
		}
	})
}

// TestCSVWriter_DetailsFormatting CSVDetails
//
// CSVWriter
// - ServiceTarget, Service, Version, Banner
func TestCSVWriter_DetailsFormatting(t *testing.T) {
	dir := createTestDir(t)
	filePath := filepath.Join(dir, "test.csv")

	writer, _ := NewCSVWriter(filePath)
	defer func() { _ = writer.Close() }()

	_ = writer.WriteHeader()

	// Serviceservice, version, banner
	result := createTestResult(
		TypeService,
		"192.168.1.1:80",
		"OPEN",
		map[string]interface{}{
			"service": "http",
			"version": "Apache/2.4",
			"banner":  "Welcome",
		},
	)
	_ = writer.Write(result)
	writer.Close()

	content := readFileContent(t, filePath)

	// Services
	if !strings.Contains(content, "# Services") {
		t.Error("CSV '# Services' ")
	}

	// service
	if !strings.Contains(content, "http") {
		t.Error("CSVservice 'http'")
	}

	// version
	if !strings.Contains(content, "Apache/2.4") {
		t.Error("CSVversion 'Apache/2.4'")
	}

	// banner
	if !strings.Contains(content, "Welcome") {
		t.Error("CSVbanner 'Welcome'")
	}

	t.Logf("✓ CSV Details")
}

// TestJSONWriter_FlushAndFormat JSONFlushGetFormat
func TestJSONWriter_FlushAndFormat(t *testing.T) {
	dir := createTestDir(t)
	filePath := filepath.Join(dir, "test.json")

	writer, _ := NewJSONWriter(filePath)
	defer func() { _ = writer.Close() }()

	// GetFormat
	if writer.GetFormat() != FormatJSON {
		t.Errorf("GetFormatFormatJSON%v", writer.GetFormat())
	}

	_ = writer.WriteHeader()
	writer.Write(createTestResult(TypePort, "test", "test", nil))

	// Flush
	if err := writer.Flush(); err != nil {
		t.Errorf("Flush: %v", err)
	}

	// Flush
	writer.Close()
	if err := writer.Flush(); err != nil {
		t.Errorf("Flush: %v", err)
	}

	t.Logf("✓ JSON FlushGetFormat")
}

// TestCSVWriter_FlushAndFormat CSVFlushGetFormat
func TestCSVWriter_FlushAndFormat(t *testing.T) {
	dir := createTestDir(t)
	filePath := filepath.Join(dir, "test.csv")

	writer, _ := NewCSVWriter(filePath)
	defer func() { _ = writer.Close() }()

	// GetFormat
	if writer.GetFormat() != FormatCSV {
		t.Errorf("GetFormatFormatCSV%v", writer.GetFormat())
	}

	_ = writer.WriteHeader()
	writer.Write(createTestResult(TypePort, "test", "test", nil))

	// Flush
	if err := writer.Flush(); err != nil {
		t.Errorf("Flush: %v", err)
	}

	// Flush
	writer.Close()
	if err := writer.Flush(); err != nil {
		t.Errorf("Flush: %v", err)
	}

	t.Logf("✓ CSV FlushGetFormat")
}

// =============================================================================
// Manager -
// =============================================================================

// TestNewManager_Success Manager
func TestNewManager_Success(t *testing.T) {
	dir := createTestDir(t)

	tests := []struct {
		name   string
		format Format
	}{
		{"TXT", FormatTXT},
		{"JSON", FormatJSON},
		{"CSV", FormatCSV},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			config := &ManagerConfig{
				OutputPath: filepath.Join(dir, "test."+string(tt.format)),
				Format:     tt.format,
			}

			manager, err := NewManager(config)
			if err != nil {
				t.Fatalf("NewManager: %v", err)
			}
			defer func() { _ = manager.Close() }()

			if manager == nil {
				t.Fatal("Managernil")
			}

			t.Logf("✓ %s Manager", tt.name)
		})
	}
}

// TestNewManager_NilConfig nil
func TestNewManager_NilConfig(t *testing.T) {
	_, err := NewManager(nil)
	if err == nil {
		t.Error("nil")
	}

	if !strings.Contains(err.Error(), "cannot be nil") {
		t.Errorf(": %v", err)
	}

	t.Logf("✓ nil")
}

// TestNewManager_InvalidFormat
func TestNewManager_InvalidFormat(t *testing.T) {
	dir := createTestDir(t)

	config := &ManagerConfig{
		OutputPath: filepath.Join(dir, "test.invalid"),
		Format:     Format("invalid"),
	}

	_, err := NewManager(config)
	if err == nil {
		t.Error("")
	}

	if !strings.Contains(err.Error(), "unsupported") {
		t.Errorf(": %v", err)
	}

	t.Logf("✓ ")
}

// TestManager_SaveResult
func TestManager_SaveResult(t *testing.T) {
	dir := createTestDir(t)

	config := &ManagerConfig{
		OutputPath: filepath.Join(dir, "test.txt"),
		Format:     FormatTXT,
	}

	manager, err := NewManager(config)
	if err != nil {
		t.Fatalf("NewManager: %v", err)
	}
	defer func() { _ = manager.Close() }()

	//
	result := createTestResult(TypePort, "192.168.1.1:80", "OPEN", nil)
	if err := manager.SaveResult(result); err != nil {
		t.Fatalf("SaveResult: %v", err)
	}

	//
	for i := 1; i <= 5; i++ {
		result := createTestResult(
			TypePort,
			fmt.Sprintf("192.168.1.1:%d", 80+i),
			"OPEN",
			nil,
		)
		if err := manager.SaveResult(result); err != nil {
			t.Fatalf("%dSaveResult: %v", i, err)
		}
	}

	manager.Close()

	//
	content := readFileContent(t, config.OutputPath)
	if len(content) == 0 {
		t.Error("")
	}

	//
	if !strings.Contains(content, "# =====  =====") {
		t.Errorf("")
	}

	//
	if !strings.Contains(content, "192.168.1.1") {
		t.Errorf("")
	}

	t.Logf("✓ SaveResult")
}

// TestManager_SaveNilResult nil
func TestManager_SaveNilResult(t *testing.T) {
	dir := createTestDir(t)

	config := &ManagerConfig{
		OutputPath: filepath.Join(dir, "test.txt"),
		Format:     FormatTXT,
	}

	manager, err := NewManager(config)
	if err != nil {
		t.Fatalf("NewManager: %v", err)
	}
	defer func() { _ = manager.Close() }()

	// nil
	err = manager.SaveResult(nil)
	if err == nil {
		t.Error("nil")
	}

	if !strings.Contains(err.Error(), "cannot be nil") {
		t.Errorf(": %v", err)
	}

	t.Logf("✓ nil")
}

// TestManager_Flush Flush
func TestManager_Flush(t *testing.T) {
	dir := createTestDir(t)

	config := &ManagerConfig{
		OutputPath: filepath.Join(dir, "test.txt"),
		Format:     FormatTXT,
	}

	manager, err := NewManager(config)
	if err != nil {
		t.Fatalf("NewManager: %v", err)
	}
	defer func() { _ = manager.Close() }()

	//
	result := createTestResult(TypePort, "test", "test", nil)
	_ = manager.SaveResult(result)

	// Flush
	if err := manager.Flush(); err != nil {
		t.Errorf("Flush: %v", err)
	}

	t.Logf("✓ Flush")
}

// TestManager_Close Close
func TestManager_Close(t *testing.T) {
	dir := createTestDir(t)

	config := &ManagerConfig{
		OutputPath: filepath.Join(dir, "test.txt"),
		Format:     FormatTXT,
	}

	manager, err := NewManager(config)
	if err != nil {
		t.Fatalf("NewManager: %v", err)
	}

	// Close
	if closeErr := manager.Close(); closeErr != nil {
		t.Errorf("Close: %v", closeErr)
	}

	// Close
	if closeErr := manager.Close(); closeErr != nil {
		t.Errorf("Close: %v", closeErr)
	}

	// CloseSave
	result := createTestResult(TypePort, "test", "test", nil)
	err = manager.SaveResult(result)
	if err == nil {
		t.Error("CloseSave")
	}

	// CloseFlush
	err = manager.Flush()
	if err == nil {
		t.Error("CloseFlush")
	}

	t.Logf("✓ Close")
}

// TestManager_ConcurrentSave
func TestManager_ConcurrentSave(t *testing.T) {
	dir := createTestDir(t)

	config := &ManagerConfig{
		OutputPath: filepath.Join(dir, "test.txt"),
		Format:     FormatTXT,
	}

	manager, err := NewManager(config)
	if err != nil {
		t.Fatalf("NewManager: %v", err)
	}
	defer func() { _ = manager.Close() }()

	numGoroutines := 10
	savesPerGoroutine := 10

	var wg sync.WaitGroup
	wg.Add(numGoroutines)

	for i := 0; i < numGoroutines; i++ {
		go func(id int) {
			defer wg.Done()

			for j := 0; j < savesPerGoroutine; j++ {
				result := createTestResult(
					TypePort,
					fmt.Sprintf("192.168.%d.%d:80", id, j),
					"OPEN",
					nil,
				)
				_ = manager.SaveResult(result)
			}
		}(i)
	}

	wg.Wait()
	manager.Close()

	//
	content := readFileContent(t, config.OutputPath)

	//
	if content == "" {
		t.Error("")
	}

	//
	if !strings.Contains(content, "# =====  =====") {
		t.Errorf("")
	}

	//
	if !strings.Contains(content, "192.168.") {
		t.Errorf("")
	}

	lines := strings.Split(strings.TrimSpace(content), "\n")
	t.Logf("✓ %dgoroutine%d%d",
		numGoroutines, savesPerGoroutine, len(lines))
}
