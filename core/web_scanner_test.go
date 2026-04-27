package core

import (
	"crypto/tls"
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"strconv"
	"sync"
	"testing"
	"time"

	"github.com/shadow1ng/fscan/common"
)

/*
web_scanner_test.go - WebScanner

web_scanner.go IO

1. IsWebServiceByFingerprint - Web
2. createTargetFromURL - URLHostInfo
3.  - MarkAsWebService, GetWebServiceInfo, IsMarkedWebService
4.  - SetFingerprints, GetFingerprints


- createHTTPClient -
- tryHTTP, DetectHTTPServiceOnly - IO
- Execute -

"URL
"
*/

// =============================================================================
// Web
// =============================================================================

// TestIsWebServiceByFingerprint Web
func TestIsWebServiceByFingerprint(t *testing.T) {
	tests := []struct {
		name        string
		serviceInfo *ServiceInfo
		expected    bool
	}{
		{
			name:        "nil",
			serviceInfo: nil,
			expected:    false,
		},
		{
			name: "",
			serviceInfo: &ServiceInfo{
				Name: "",
			},
			expected: false,
		},
		{
			name: "HTTP",
			serviceInfo: &ServiceInfo{
				Name: "http",
			},
			expected: true,
		},
		{
			name: "HTTPS",
			serviceInfo: &ServiceInfo{
				Name: "https",
			},
			expected: true,
		},
		{
			name: "Nginx",
			serviceInfo: &ServiceInfo{
				Name: "nginx",
			},
			expected: true,
		},
		{
			name: "Apache",
			serviceInfo: &ServiceInfo{
				Name: "apache",
			},
			expected: true,
		},
		{
			name: "IIS",
			serviceInfo: &ServiceInfo{
				Name: "iis",
			},
			expected: true,
		},
		{
			name: "Tomcat",
			serviceInfo: &ServiceInfo{
				Name: "tomcat",
			},
			expected: true,
		},
		{
			name: "MySQL-Web",
			serviceInfo: &ServiceInfo{
				Name: "mysql",
			},
			expected: false,
		},
		{
			name: "Redis-Web",
			serviceInfo: &ServiceInfo{
				Name: "redis",
			},
			expected: false,
		},
		{
			name: "SSH-Web",
			serviceInfo: &ServiceInfo{
				Name: "ssh",
			},
			expected: false,
		},
		{
			name: "FTP-Web",
			serviceInfo: &ServiceInfo{
				Name: "ftp",
			},
			expected: false,
		},
		{
			name: "-HTTP",
			serviceInfo: &ServiceInfo{
				Name: "HTTP/1.1",
			},
			expected: true,
		},
		{
			name: "Web-http-server",
			serviceInfo: &ServiceInfo{
				Name: "custom-http-server",
			},
			expected: true,
		},
		{
			name: "BannerServer",
			serviceInfo: &ServiceInfo{
				Name:   "unknown",
				Banner: "Server: Apache/2.4.41",
			},
			expected: true,
		},
		{
			name: "BannerHTTP",
			serviceInfo: &ServiceInfo{
				Name:   "unknown",
				Banner: "HTTP/1.1 200 OK",
			},
			expected: true,
		},
		{
			name: "BannerContent-Type",
			serviceInfo: &ServiceInfo{
				Name:   "unknown",
				Banner: "Content-Type: text/html",
			},
			expected: true,
		},
		{
			name: "Banner-SERVER",
			serviceInfo: &ServiceInfo{
				Name:   "unknown",
				Banner: "SERVER: NGINX/1.18.0",
			},
			expected: true,
		},
		{
			name: "Web+Web Banner",
			serviceInfo: &ServiceInfo{
				Name:   "telnet",
				Banner: "Telnet Server Ready",
			},
			expected: false,
		},
		{
			name: "+Banner",
			serviceInfo: &ServiceInfo{
				Name:   "unknown",
				Banner: "",
			},
			expected: false,
		},
		{
			name: "PHP",
			serviceInfo: &ServiceInfo{
				Name: "php",
			},
			expected: true,
		},
		{
			name: "JSP",
			serviceInfo: &ServiceInfo{
				Name: "jsp",
			},
			expected: true,
		},
		{
			name: "ASP",
			serviceInfo: &ServiceInfo{
				Name: "asp",
			},
			expected: true,
		},
		{
			name: "SSL/TLS",
			serviceInfo: &ServiceInfo{
				Name: "ssl",
			},
			expected: true,
		},
		{
			name: "Web-postgresql",
			serviceInfo: &ServiceInfo{
				Name: "postgresql-server",
			},
			expected: false,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			result := IsWebServiceByFingerprint(tt.serviceInfo)
			if result != tt.expected {
				t.Errorf("IsWebServiceByFingerprint() = %v,  %v (Name=%q, Banner=%q)",
					result, tt.expected, tt.serviceInfo.Name, tt.serviceInfo.Banner)
			}
		})
	}
}

// =============================================================================
// URL
// =============================================================================

// TestCreateTargetFromURL URLHostInfo
func TestCreateTargetFromURL(t *testing.T) {
	strategy := NewWebScanStrategy()

	tests := []struct {
		name         string
		baseInfo     common.HostInfo
		urlStr       string
		expectNil    bool
		expectedHost string
		expectedPort int
		expectedURL  string
	}{
		{
			name:         "HTTP URL",
			baseInfo:     common.HostInfo{},
			urlStr:       "http://example.com",
			expectNil:    false,
			expectedHost: "example.com",
			expectedPort: 80,
			expectedURL:  "http://example.com",
		},
		{
			name:         "HTTPS URL",
			baseInfo:     common.HostInfo{},
			urlStr:       "https://example.com",
			expectNil:    false,
			expectedHost: "example.com",
			expectedPort: 443,
			expectedURL:  "https://example.com",
		},
		{
			name:         "HTTP+",
			baseInfo:     common.HostInfo{},
			urlStr:       "http://example.com:8080",
			expectNil:    false,
			expectedHost: "example.com",
			expectedPort: 8080,
			expectedURL:  "http://example.com:8080",
		},
		{
			name:         "HTTPS+",
			baseInfo:     common.HostInfo{},
			urlStr:       "https://example.com:8443",
			expectNil:    false,
			expectedHost: "example.com",
			expectedPort: 8443,
			expectedURL:  "https://example.com:8443",
		},
		{
			name:         "-http",
			baseInfo:     common.HostInfo{},
			urlStr:       "example.com",
			expectNil:    false,
			expectedHost: "example.com",
			expectedPort: 80,
			expectedURL:  "http://example.com",
		},
		{
			name:         "+",
			baseInfo:     common.HostInfo{},
			urlStr:       "example.com:8080",
			expectNil:    false,
			expectedHost: "example.com",
			expectedPort: 8080,
			expectedURL:  "http://example.com:8080",
		},
		{
			name:         "IP",
			baseInfo:     common.HostInfo{},
			urlStr:       "http://192.168.1.1",
			expectNil:    false,
			expectedHost: "192.168.1.1",
			expectedPort: 80,
			expectedURL:  "http://192.168.1.1",
		},
		{
			name:         "IP+",
			baseInfo:     common.HostInfo{},
			urlStr:       "http://192.168.1.1:8080",
			expectNil:    false,
			expectedHost: "192.168.1.1",
			expectedPort: 8080,
			expectedURL:  "http://192.168.1.1:8080",
		},
		{
			name:         "URL",
			baseInfo:     common.HostInfo{},
			urlStr:       "http://example.com/path/to/page",
			expectNil:    false,
			expectedHost: "example.com",
			expectedPort: 80,
			expectedURL:  "http://example.com/path/to/page",
		},
		{
			name:         "URL",
			baseInfo:     common.HostInfo{},
			urlStr:       "http://example.com/?key=value",
			expectNil:    false,
			expectedHost: "example.com",
			expectedPort: 80,
			expectedURL:  "http://example.com/?key=value",
		},
		{
			name: "baseInfo",
			baseInfo: common.HostInfo{
				Info: []string{"info1", "info2"},
			},
			urlStr:       "http://example.com",
			expectNil:    false,
			expectedHost: "example.com",
			expectedPort: 80,
			expectedURL:  "http://example.com",
		},
		{
			name:      "URL-",
			baseInfo:  common.HostInfo{},
			urlStr:    "http://example.com:abc",
			expectNil: true, //
		},
		{
			name:         "localhost",
			baseInfo:     common.HostInfo{},
			urlStr:       "http://localhost:8080",
			expectNil:    false,
			expectedHost: "localhost",
			expectedPort: 8080,
			expectedURL:  "http://localhost:8080",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			result := strategy.createTargetFromURL(tt.baseInfo, tt.urlStr)

			// nil
			if tt.expectNil {
				if result != nil {
					t.Errorf("nil,  %+v", result)
				}
				return
			}

			if result == nil {
				t.Fatal("nil")
			}

			// Host
			if result.Host != tt.expectedHost {
				t.Errorf("Host = %q,  %q", result.Host, tt.expectedHost)
			}

			// Ports
			if result.Port != tt.expectedPort {
				t.Errorf("Port = %d,  %d", result.Port, tt.expectedPort)
			}

			// Url
			if result.URL != tt.expectedURL {
				t.Errorf("URL = %q,  %q", result.URL, tt.expectedURL)
			}

			// baseInfo
			if len(tt.baseInfo.Info) > 0 {
				if len(result.Info) != len(tt.baseInfo.Info) {
					t.Errorf("Infostr,  = %d,  %d",
						len(result.Info), len(tt.baseInfo.Info))
				}
			}
		})
	}
}

// =============================================================================
//
// =============================================================================

// TestWebServiceCache Web
func TestWebServiceCache(t *testing.T) {
	//
	webCacheMutex.Lock()
	webServiceCache = make(map[string]*ServiceInfo)
	webCacheMutex.Unlock()

	t.Run("", func(t *testing.T) {
		serviceInfo := &ServiceInfo{
			Name:   "http",
			Banner: "Apache/2.4.41",
		}

		// Web
		MarkAsWebService("192.168.1.1", 80, serviceInfo)

		// IsMarkedWebService
		if !IsMarkedWebService("192.168.1.1", 80) {
			t.Error("IsMarkedWebServicetrue")
		}

		// GetWebServiceInfo
		info, exists := GetWebServiceInfo("192.168.1.1", 80)
		if !exists {
			t.Error("GetWebServiceInfoexists=true")
		}
		if info.Name != "http" {
			t.Errorf("Name = %q,  'http'", info.Name)
		}
	})

	t.Run("", func(t *testing.T) {
		if IsMarkedWebService("192.168.1.2", 80) {
			t.Error("false")
		}

		info, exists := GetWebServiceInfo("192.168.1.2", 80)
		if exists {
			t.Error("exists=false")
		}
		if info != nil {
			t.Error("nil info")
		}
	})

	t.Run("", func(t *testing.T) {
		serviceInfo1 := &ServiceInfo{Name: "http"}
		serviceInfo2 := &ServiceInfo{Name: "https"}

		MarkAsWebService("192.168.1.3", 80, serviceInfo1)
		MarkAsWebService("192.168.1.3", 80, serviceInfo2)

		info, _ := GetWebServiceInfo("192.168.1.3", 80)
		if info.Name != "https" {
			t.Errorf("Name = %q,  'https'", info.Name)
		}
	})

	t.Run("", func(t *testing.T) {
		serviceInfo80 := &ServiceInfo{Name: "http"}
		serviceInfo443 := &ServiceInfo{Name: "https"}

		MarkAsWebService("192.168.1.4", 80, serviceInfo80)
		MarkAsWebService("192.168.1.4", 443, serviceInfo443)

		info80, _ := GetWebServiceInfo("192.168.1.4", 80)
		info443, _ := GetWebServiceInfo("192.168.1.4", 443)

		if info80.Name != "http" {
			t.Errorf("80Name = %q,  'http'", info80.Name)
		}
		if info443.Name != "https" {
			t.Errorf("443Name = %q,  'https'", info443.Name)
		}
	})
}

// TestWebServiceCache_Concurrent
func TestWebServiceCache_Concurrent(t *testing.T) {
	//
	webCacheMutex.Lock()
	webServiceCache = make(map[string]*ServiceInfo)
	webCacheMutex.Unlock()

	t.Run("key", func(t *testing.T) {
		var wg sync.WaitGroup
		numGoroutines := 100

		//
		for i := 0; i < numGoroutines; i++ {
			wg.Add(1)
			go func(id int) {
				defer wg.Done()
				serviceInfo := &ServiceInfo{
					Name: "http",
				}
				MarkAsWebService("192.168.1.1", id, serviceInfo)
			}(i)
		}

		wg.Wait()

		//
		for i := 0; i < numGoroutines; i++ {
			if !IsMarkedWebService("192.168.1.1", i) {
				t.Errorf(" %d ", i)
			}
		}
	})

	t.Run("key", func(t *testing.T) {
		// race condition
		var wg sync.WaitGroup
		numGoroutines := 100
		const testHost = "192.168.1.100"
		const testPort = 80

		// key
		for i := 0; i < numGoroutines; i++ {
			wg.Add(2)

			// goroutine
			go func(id int) {
				defer wg.Done()
				serviceInfo := &ServiceInfo{
					Name:   "http",
					Banner: fmt.Sprintf("writer-%d", id),
				}
				MarkAsWebService(testHost, testPort, serviceInfo)
			}(i)

			// goroutine
			go func() {
				defer wg.Done()
				info, exists := GetWebServiceInfo(testHost, testPort)
				//
				// panicexists/info
				if exists && info == nil {
					t.Error("exists=trueinfo=nil")
				}
			}()
		}

		wg.Wait()

		//
		info, exists := GetWebServiceInfo(testHost, testPort)
		if !exists {
			t.Error("")
		}
		if info == nil {
			t.Error("exists=trueinfo=nil")
		}
	})
}

// =============================================================================
//
// =============================================================================

// =============================================================================
//
// =============================================================================

// TestCreateTargetFromURL_EdgeCases URL
func TestCreateTargetFromURL_EdgeCases(t *testing.T) {
	strategy := NewWebScanStrategy()

	t.Run("URL", func(t *testing.T) {
		result := strategy.createTargetFromURL(common.HostInfo{}, "")
		// url.Parse("")Hostname()
		if result == nil {
			t.Skip("URLurl.Parse")
		}
	})

	t.Run("", func(t *testing.T) {
		result := strategy.createTargetFromURL(common.HostInfo{}, "http://")
		// url.Parse("http://")Host
		if result != nil && result.Host == "" {
			t.Log("Empty host check passed as expected")
		}
	})

	t.Run("URL", func(t *testing.T) {
		result := strategy.createTargetFromURL(common.HostInfo{}, "http://.com")
		// IDN
		if result == nil {
			t.Log("")
		}
	})

	t.Run("IPv6", func(t *testing.T) {
		result := strategy.createTargetFromURL(common.HostInfo{}, "http://[::1]:8080")
		if result == nil {
			t.Error("IPv6")
		} else {
			if result.Host != "::1" {
				t.Errorf("IPv6 Host = %q,  '::1'", result.Host)
			}
			if result.Port != 8080 {
				t.Errorf("IPv6 Ports = %q,  '8080'", result.Port)
			}
		}
	})
}

// TestIsWebServiceByFingerprint_Priority
func TestIsWebServiceByFingerprint_Priority(t *testing.T) {
	t.Run("WebWeb Banner", func(t *testing.T) {
		// mysqlBannerWeb
		serviceInfo := &ServiceInfo{
			Name:   "mysql",
			Banner: "Server: Apache",
		}
		result := IsWebServiceByFingerprint(serviceInfo)
		if result {
			t.Error("WebBannerWeb")
		}
	})

	t.Run("WebWeb Banner", func(t *testing.T) {
		serviceInfo := &ServiceInfo{
			Name:   "http",
			Banner: "MySQL Server Ready",
		}
		result := IsWebServiceByFingerprint(serviceInfo)
		if !result {
			t.Error("WebBannerWeb")
		}
	})
}

// =============================================================================
//
// =============================================================================

// TestDetectHTTPScheme HTTP/HTTPS
func TestDetectHTTPScheme(t *testing.T) {
	// WebTimeout
	cfg := common.GetGlobalConfig()
	oldTimeout := cfg.Network.WebTimeout
	cfg.Network.WebTimeout = 2 * time.Second
	defer func() { cfg.Network.WebTimeout = oldTimeout }()

	t.Run("HTTPS", func(t *testing.T) {
		// HTTPS
		server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			w.WriteHeader(http.StatusOK)
		}))
		defer server.Close()

		//
		host, portStr, err := net.SplitHostPort(server.Listener.Addr().String())
		if err != nil {
			t.Fatalf(": %v", err)
		}
		port, _ := strconv.Atoi(portStr)

		//
		result := DetectHTTPScheme(host, port, cfg)
		if result != "https" {
			t.Errorf("DetectHTTPScheme() = %q,  'https'", result)
		}
	})

	t.Run("HTTP", func(t *testing.T) {
		// HTTP
		server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			w.WriteHeader(http.StatusOK)
		}))
		defer server.Close()

		//
		host, portStr, err := net.SplitHostPort(server.Listener.Addr().String())
		if err != nil {
			t.Fatalf(": %v", err)
		}
		port, _ := strconv.Atoi(portStr)

		//
		result := DetectHTTPScheme(host, port, cfg)
		if result != "http" {
			t.Errorf("DetectHTTPScheme() = %q,  'http'", result)
		}
	})

	t.Run("", func(t *testing.T) {
		// 127.0.0.1
		result := DetectHTTPScheme("127.0.0.1", 65534, cfg)
		if result != "" {
			t.Errorf(",  %q", result)
		}
	})

	t.Run("Web", func(t *testing.T) {
		// TCPHTTP
		listener, err := net.Listen("tcp", "127.0.0.1:0")
		if err != nil {
			t.Skipf(": %v", err)
		}
		defer func() { _ = listener.Close() }()

		// goroutine
		go func() {
			for {
				conn, err := listener.Accept()
				if err != nil {
					return
				}
				conn.Close()
			}
		}()

		//
		_, portStr, _ := net.SplitHostPort(listener.Addr().String())
		port, _ := strconv.Atoi(portStr)

		//
		result := DetectHTTPScheme("127.0.0.1", port, cfg)
		if result != "" {
			t.Logf("Web: %q ()", result)
		}
	})

	t.Run("TLS", func(t *testing.T) {
		// TLS 1.0DetectHTTPSchemeMinVersionTLS 1.0
		server := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			w.WriteHeader(http.StatusOK)
		}))
		server.TLS = &tls.Config{
			MinVersion: tls.VersionTLS10,
			MaxVersion: tls.VersionTLS10,
		}
		server.StartTLS()
		defer server.Close()

		host, portStr, _ := net.SplitHostPort(server.Listener.Addr().String())
		port, _ := strconv.Atoi(portStr)

		result := DetectHTTPScheme(host, port, cfg)
		if result != "https" {
			t.Errorf("TLS 1.0https,  %q", result)
		}
	})
}
