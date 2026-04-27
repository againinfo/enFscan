package core

import (
	"bytes"
	"io"
	"net"
	"testing"
	"time"
)

/*
service_probe_test.go - ServiceProbe

service_probe.go IO

1. buildServiceInfo -
2. handleNoMatch - HTTP
3. handleHardMatch -
4. readFromConn -


- SmartIdentify, PortInfo - IO +
- Write, Read, Connect - IO
-  -  PortMap  VScan

"IO
"
*/

// =============================================================================
//
// =============================================================================

// TestBuildServiceInfo
func TestBuildServiceInfo(t *testing.T) {
	tests := []struct {
		name           string
		setupInfo      func() *SmartPortInfoScanner
		expectedName   string
		expectedBanner string
		hasExtras      bool
	}{
		{
			name: "",
			setupInfo: func() *SmartPortInfoScanner {
				scanner := &SmartPortInfoScanner{
					Address: "192.168.1.1",
					Port:    80,
					info: &Info{
						Result: Result{
							Service: Service{
								Name: "http",
								Extras: map[string]string{
									"version": "Apache/2.4.41",
									"os":      "Linux",
								},
							},
							Banner: "Apache/2.4.41 (Ubuntu)",
						},
					},
				}
				return scanner
			},
			expectedName:   "http",
			expectedBanner: "Apache/2.4.41 (Ubuntu)",
			hasExtras:      true,
		},
		{
			name: "",
			setupInfo: func() *SmartPortInfoScanner {
				scanner := &SmartPortInfoScanner{
					Address: "192.168.1.1",
					Port:    22,
					info: &Info{
						Result: Result{
							Service: Service{
								Name:   "ssh",
								Extras: map[string]string{},
							},
							Banner: "",
						},
					},
				}
				return scanner
			},
			expectedName:   "ssh",
			expectedBanner: "",
			hasExtras:      false,
		},
		{
			name: "",
			setupInfo: func() *SmartPortInfoScanner {
				scanner := &SmartPortInfoScanner{
					Address: "192.168.1.1",
					Port:    9999,
					info: &Info{
						Result: Result{
							Service: Service{
								Name:   "unknown",
								Extras: map[string]string{},
							},
							Banner: "Binary data",
						},
					},
				}
				return scanner
			},
			expectedName:   "unknown",
			expectedBanner: "Binary data",
			hasExtras:      false,
		},
		{
			name: "",
			setupInfo: func() *SmartPortInfoScanner {
				scanner := &SmartPortInfoScanner{
					Address: "192.168.1.1",
					Port:    3306,
					info: &Info{
						Result: Result{
							Service: Service{
								Name: "mysql",
								Extras: map[string]string{
									"version": "5.7.33",
									"product": "MySQL",
								},
							},
							Banner: "MySQL 5.7.33",
						},
					},
				}
				return scanner
			},
			expectedName:   "mysql",
			expectedBanner: "MySQL 5.7.33",
			hasExtras:      true,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			scanner := tt.setupInfo()
			serviceInfo := scanner.buildServiceInfo()

			//
			if serviceInfo.Name != tt.expectedName {
				t.Errorf("Name = %q,  %q", serviceInfo.Name, tt.expectedName)
			}

			// Banner
			if serviceInfo.Banner != tt.expectedBanner {
				t.Errorf("Banner = %q,  %q", serviceInfo.Banner, tt.expectedBanner)
			}

			// Extras
			if tt.hasExtras && len(serviceInfo.Extras) == 0 {
				t.Error("Extras")
			}

			// Version
			if version, ok := serviceInfo.Extras["version"]; ok {
				if serviceInfo.Version != version {
					t.Errorf("Version = %q, Extras %q", serviceInfo.Version, version)
				}
			}

			// Extrasnil
			if serviceInfo.Extras == nil {
				t.Error("Extrasnil")
			}
		})
	}
}

// TestBuildServiceInfo_EmptyExtras Extras
func TestBuildServiceInfo_EmptyExtras(t *testing.T) {
	scanner := &SmartPortInfoScanner{
		Address: "192.168.1.1",
		Port:    80,
		info: &Info{
			Result: Result{
				Service: Service{
					Name:   "http",
					Extras: nil, // nil Extras
				},
				Banner: "Test",
			},
		},
	}

	serviceInfo := scanner.buildServiceInfo()

	// panic
	if serviceInfo.Extras == nil {
		t.Error("Extrasnil")
	}

	// Version
	if serviceInfo.Version != "" {
		t.Errorf("Version,  %q", serviceInfo.Version)
	}
}

// =============================================================================
// HTTP
// =============================================================================

// TestHandleNoMatch_HTTPDetection HTTP
func TestHandleNoMatch_HTTPDetection(t *testing.T) {
	tests := []struct {
		name            string
		banner          string
		softFound       bool
		expectedService string
	}{
		{
			name:            "HTTP-",
			banner:          "HTTP/1.1 200 OK Server: nginx", // TrimBanner\r\n
			softFound:       false,
			expectedService: "http",
		},
		{
			name:            "HTTP-http/",
			banner:          "http/1.0 404 Not Found", //
			softFound:       false,
			expectedService: "http", //
		},
		{
			name:            "HTML-html",
			banner:          "<html><body>Test</body></html>",
			softFound:       false,
			expectedService: "http",
		},
		{
			name:            "HTML-HTML",
			banner:          "<!DOCTYPE HTML>", //
			softFound:       false,
			expectedService: "http", //
		},
		{
			name:            "HTTP-Http/",
			banner:          "Http/2.0 200 OK",
			softFound:       false,
			expectedService: "http",
		},
		{
			name:            "HTML-HtMl",
			banner:          "<HtMl><body>Test</body></HtMl>",
			softFound:       false,
			expectedService: "http",
		},
		{
			name:            "HTTP",
			banner:          "SSH-2.0-OpenSSH_7.4",
			softFound:       false,
			expectedService: "unknown",
		},
		{
			name:            "Banner",
			banner:          "",
			softFound:       false,
			expectedService: "unknown",
		},
		{
			name:            "",
			banner:          "Binary Data", // TrimBanner\x00\x01\x02\x03TrimSpace
			softFound:       false,
			expectedService: "unknown",
		},
		{
			name:            "-HTTP",
			banner:          "HTTP/1.1 200 OK",
			softFound:       true, // HTTP
			expectedService: "test-service",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			info := &Info{
				Result: Result{},
			}

			//
			var softMatch Match
			if tt.softFound {
				softMatch = Match{
					Service: "test-service",
				}
			}

			// handleNoMatch
			info.handleNoMatch([]byte(tt.banner), &info.Result, tt.softFound, softMatch)

			//
			if info.Result.Service.Name != tt.expectedService {
				t.Errorf("Service.Name = %q,  %q", info.Result.Service.Name, tt.expectedService)
			}

			// Banner
			if info.Result.Banner != tt.banner {
				t.Errorf("Banner = %q,  %q", info.Result.Banner, tt.banner)
			}

			// Found
			if tt.softFound && !info.Found {
				t.Error("Foundtrue")
			}
		})
	}
}

// TestHandleNoMatch_HTTPVariants HTTP
func TestHandleNoMatch_HTTPVariants(t *testing.T) {
	// "HTTP/""html"http
	httpVariants := []string{
		"HTTP/1.0 200 OK",
		"HTTP/1.1 404 Not Found",
		"HTTP/2 500 Internal Server Error",
		"<html>",
		"<!DOCTYPE html>",
		"Content-Type: text/html",
	}

	for _, banner := range httpVariants {
		t.Run(banner, func(t *testing.T) {
			info := &Info{
				Result: Result{},
			}

			info.handleNoMatch([]byte(banner), &info.Result, false, Match{})

			if info.Result.Service.Name != "http" {
				t.Errorf("Banner %q http,  %q", banner, info.Result.Service.Name)
			}
		})
	}
}

// =============================================================================
//
// =============================================================================

// TestHandleHardMatch
func TestHandleHardMatch(t *testing.T) {
	tests := []struct {
		name             string
		response         []byte
		matchService     string
		expectedService  string
		expectedFound    bool
		checkMicrosoftDS bool
	}{
		{
			name:            "HTTP",
			response:        []byte("HTTP/1.1 200 OK\r\nServer: nginx/1.18.0"),
			matchService:    "http",
			expectedService: "http",
			expectedFound:   true,
		},
		{
			name:            "SSH",
			response:        []byte("SSH-2.0-OpenSSH_8.0"),
			matchService:    "ssh",
			expectedService: "ssh",
			expectedFound:   true,
		},
		{
			name:             "Microsoft-DS",
			response:         []byte("SMB Domain Info"),
			matchService:     "microsoft-ds",
			expectedService:  "microsoft-ds",
			expectedFound:    true,
			checkMicrosoftDS: true,
		},
		{
			name:            "",
			response:        []byte(""),
			matchService:    "unknown",
			expectedService: "unknown",
			expectedFound:   true,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			info := &Info{
				Result: Result{
					Service: Service{
						Extras: make(map[string]string),
					},
				},
			}

			// Match
			match := &Match{
				Service: tt.matchService,
			}

			// handleHardMatch
			info.handleHardMatch(tt.response, match)

			//
			if info.Result.Service.Name != tt.expectedService {
				t.Errorf("Service.Name = %q,  %q", info.Result.Service.Name, tt.expectedService)
			}

			// Found
			if info.Found != tt.expectedFound {
				t.Errorf("Found = %v,  %v", info.Found, tt.expectedFound)
			}

			// Banner
			if info.Result.Banner == "" && len(tt.response) > 0 {
				t.Error("Banner")
			}

			// microsoft-ds
			if tt.checkMicrosoftDS {
				if hostname, ok := info.Result.Service.Extras["hostname"]; !ok {
					t.Error("microsoft-dshostname")
				} else if hostname != info.Result.Banner {
					t.Errorf("hostname = %q, Banner %q", hostname, info.Result.Banner)
				}
			}
		})
	}
}

// =============================================================================
//
// =============================================================================

// mockConn
type mockConn struct {
	data        []byte
	readPos     int
	chunkSize   int // Read
	closed      bool
	shouldError bool
}

func (m *mockConn) Read(b []byte) (n int, err error) {
	if m.closed {
		return 0, io.EOF
	}

	if m.shouldError {
		return 0, net.ErrClosed
	}

	if m.readPos >= len(m.data) {
		return 0, io.EOF
	}

	//
	// chunkSizeRead
	readSize := m.chunkSize
	if readSize == 0 {
		// chunkSize=0
		readSize = len(b)
	}

	remaining := len(m.data) - m.readPos
	if readSize > remaining {
		readSize = remaining
	}
	if readSize > len(b) {
		readSize = len(b)
	}

	copy(b, m.data[m.readPos:m.readPos+readSize])
	m.readPos += readSize

	// readFromConn count < size
	//  chunkSize > 0EOF
	// readFromConn

	return readSize, nil
}

func (m *mockConn) Write(b []byte) (n int, err error)  { return len(b), nil }
func (m *mockConn) Close() error                       { m.closed = true; return nil }
func (m *mockConn) LocalAddr() net.Addr                { return nil }
func (m *mockConn) RemoteAddr() net.Addr               { return nil }
func (m *mockConn) SetDeadline(t time.Time) error      { return nil }
func (m *mockConn) SetReadDeadline(t time.Time) error  { return nil }
func (m *mockConn) SetWriteDeadline(t time.Time) error { return nil }

// TestReadFromConn
func TestReadFromConn(t *testing.T) {
	tests := []struct {
		name        string
		data        []byte
		chunkSize   int
		expectedLen int
	}{
		{
			name:        "",
			data:        []byte("Hello, World!"),
			chunkSize:   0, // 0
			expectedLen: 13,
		},
		{
			name:        "-",
			data:        bytes.Repeat([]byte("A"), 5000), // 2KB
			chunkSize:   2048,                            //
			expectedLen: 5000,
		},
		{
			name:        "-",
			data:        bytes.Repeat([]byte("Test"), 2048), // 8KB
			chunkSize:   2048,                               // 2KB
			expectedLen: 8192,
		},
		{
			name:        "",
			data:        []byte{},
			chunkSize:   0,
			expectedLen: 0,
		},
		{
			name:        "",
			data:        []byte("X"),
			chunkSize:   0,
			expectedLen: 1,
		},
		{
			name:        "",
			data:        bytes.Repeat([]byte("B"), 2048),
			chunkSize:   2048,
			expectedLen: 2048,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			conn := &mockConn{
				data:      tt.data,
				chunkSize: tt.chunkSize,
			}

			result, err := readFromConn(conn)

			//
			if err != nil {
				t.Errorf("readFromConn()  = %v", err)
			}

			//
			if len(result) != tt.expectedLen {
				t.Errorf(" = %d,  %d", len(result), tt.expectedLen)
			}

			//
			if !bytes.Equal(result, tt.data) {
				t.Error("")
			}
		})
	}
}

// TestReadFromConn_EOF EOF
func TestReadFromConn_EOF(t *testing.T) {
	conn := &mockConn{
		data:      []byte("Data before EOF"),
		chunkSize: 100,
	}

	result, err := readFromConn(conn)

	// EOF
	if err != nil {
		t.Errorf("EOF,  %v", err)
	}

	if len(result) != len(conn.data) {
		t.Errorf("EOF,  = %d,  %d", len(result), len(conn.data))
	}
}

// TestReadFromConn_Error
func TestReadFromConn_Error(t *testing.T) {
	conn := &mockConn{
		shouldError: true,
	}

	result, err := readFromConn(conn)

	//
	if err == nil {
		t.Error("")
	}

	// nil
	if len(result) != 0 {
		t.Errorf(",  %d", len(result))
	}
}

// =============================================================================
//
// =============================================================================

// TestReadFromConn_LargeData
func TestReadFromConn_LargeData(t *testing.T) {
	// 10MB
	largeData := bytes.Repeat([]byte("X"), 10*1024*1024)

	conn := &mockConn{
		data:      largeData,
		chunkSize: 2048, // 2KB
	}

	result, err := readFromConn(conn)

	if err != nil {
		t.Errorf(" = %v", err)
	}

	if len(result) != len(largeData) {
		t.Errorf(" = %d,  %d", len(result), len(largeData))
	}
}

// TestReadFromConn_BinaryData
func TestReadFromConn_BinaryData(t *testing.T) {
	binaryData := []byte{0x00, 0x01, 0x02, 0xFF, 0xFE, 0xFD}

	conn := &mockConn{
		data:      binaryData,
		chunkSize: 0, //
	}

	result, err := readFromConn(conn)

	if err != nil {
		t.Errorf(" = %v", err)
	}

	if !bytes.Equal(result, binaryData) {
		t.Errorf(" = %v,  %v", result, binaryData)
	}
}
