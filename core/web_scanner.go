package core

import (
	"crypto/tls"
	"fmt"
	"net"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"sync"

	"github.com/shadow1ng/fscan/common"
	"github.com/shadow1ng/fscan/common/i18n"
)

// ===============================
// Web
// ===============================

// WebPortDetector Web - API
type WebPortDetector struct{}

// GetWebPortDetector  - API
func GetWebPortDetector() *WebPortDetector {
	return &WebPortDetector{}
}

// DetectHTTPScheme HTTP/HTTPS
// TLSHTTP
// : "https", "http",  "" (Web)
func DetectHTTPScheme(host string, port int, config *common.Config) string {
	//  TCP
	if !isPortReachable(host, port, config) {
		return ""
	}

	timeout := config.Network.WebTimeout
	addr := fmt.Sprintf("%s:%d", host, port)

	// TLSHTTPS
	// HTTP
	tlsDialer := &net.Dialer{Timeout: timeout}
	tlsConn, err := tls.DialWithDialer(
		tlsDialer,
		"tcp", addr,
		&tls.Config{
			InsecureSkipVerify: true,
			MinVersion:         tls.VersionTLS10, // TLS
		},
	)

	if err == nil {
		_ = tlsConn.Close()
		return "https"
	}

	// TLS

	// HTTPHTTP
	client := &http.Client{
		Timeout: timeout,
		Transport: &http.Transport{
			DisableKeepAlives: true,
		},
		CheckRedirect: func(req *http.Request, via []*http.Request) error {
			return http.ErrUseLastResponse //
		},
	}

	// HEAD
	httpURL := fmt.Sprintf("http://%s", addr)
	resp, err := client.Head(httpURL)
	if err == nil {
		_ = resp.Body.Close()
		return "http"
	}

	// HTTP
	return ""
}

// createHTTPClient HTTP - HTTP/HTTPS
func createHTTPClient(config *common.Config) *http.Client {
	timeout := config.Network.WebTimeout

	// Transport TLS
	transport := &http.Transport{
		TLSClientConfig:   &tls.Config{InsecureSkipVerify: true},
		DisableKeepAlives: true,
		//
		DialContext: (&net.Dialer{
			Timeout: timeout,
		}).DialContext,
		// TLS
		TLSHandshakeTimeout: timeout,
	}

	//
	networkConfig := config.Network
	if networkConfig.HTTPProxy != "" {
		// HTTP
		if proxyURL, err := url.Parse(networkConfig.HTTPProxy); err == nil {
			transport.Proxy = http.ProxyURL(proxyURL)
		} else {
			common.LogError(i18n.Tr("http_proxy_config_error", err))
		}
	} else if networkConfig.Socks5Proxy != "" {
		// SOCKS5 -
		if _, err := url.Parse(networkConfig.Socks5Proxy); err == nil {
			// SOCKS5
			// HTTPWeb
			common.LogError(i18n.GetText("socks5_not_supported_web"))
		}
	}

	return &http.Client{
		Timeout:   timeout,
		Transport: transport,
		CheckRedirect: func(req *http.Request, via []*http.Request) error {
			return http.ErrUseLastResponse //
		},
	}
}

// DetectHTTPServiceOnly HTTP - API
func (w *WebPortDetector) DetectHTTPServiceOnly(host string, port int, config *common.Config) bool {
	//  TCP
	//  2×timeout  1×timeout
	if !isPortReachable(host, port, config) {
		return false
	}

	client := createHTTPClient(config)

	// HTTP
	if w.tryHTTP(client, host, port, "http") {
		return true
	}

	// HTTPS
	if w.tryHTTP(client, host, port, "https") {
		return true
	}

	return false
}

// isPortReachable TCP
//
//	HTTP/HTTPS
func isPortReachable(host string, port int, config *common.Config) bool {
	timeout := config.Network.WebTimeout
	addr := net.JoinHostPort(host, strconv.Itoa(port))

	conn, err := net.DialTimeout("tcp", addr, timeout)
	if err != nil {
		return false
	}
	_ = conn.Close()
	return true
}

// tryHTTP HTTP -
func (w *WebPortDetector) tryHTTP(client *http.Client, host string, port int, protocol string) bool {
	// URL
	var url string
	if (port == 80 && protocol == "http") || (port == 443 && protocol == "https") {
		url = fmt.Sprintf("%s://%s", protocol, host)
	} else {
		url = fmt.Sprintf("%s://%s:%d", protocol, host, port)
	}

	// HEAD
	req, err := http.NewRequest("HEAD", url, nil)
	if err != nil {
		return false
	}

	req.Header.Set("User-Agent", "fscan-web-detector/2.1")
	req.Header.Set("Accept", "*/*")

	// SafeHTTPDo
	resp, err := common.SafeHTTPDo(client, req)
	if err != nil {
		return false
	}
	defer func() { _ = resp.Body.Close() }()

	// HTTPWeb
	return resp.StatusCode > 0 && resp.StatusCode < 600
}

// ===============================
// Web
// ===============================

// Web -
var (
	webServiceCache = make(map[string]*ServiceInfo)
	webCacheMutex   sync.RWMutex
)

// IsWebServiceByFingerprint Web - API
//
//	-
var (
	nonWebKeywords = []string{
		"oracle", "mysql", "postgresql", "redis", "mongodb", "ssh",
		"telnet", "ftp", "smtp", "pop3", "imap", "ldap", "snmp", "vnc", "rdp", "smb",
	}
	webKeywords = []string{
		"http", "https", "ssl", "tls", "nginx", "apache", "iis", "tomcat",
		"jetty", "nodejs", "php", "asp", "jsp",
	}
	bannerKeywords = []string{"server:", "http/", "content-type:"}
)

// IsWebServiceByFingerprint Web
func IsWebServiceByFingerprint(serviceInfo *ServiceInfo) bool {
	if serviceInfo == nil || serviceInfo.Name == "" {
		return false
	}

	serviceName := strings.ToLower(serviceInfo.Name)

	// Web
	for _, keyword := range nonWebKeywords {
		if strings.Contains(serviceName, keyword) {
			return false
		}
	}

	// Web
	for _, keyword := range webKeywords {
		if strings.Contains(serviceName, keyword) {
			return true
		}
	}

	// Banner
	if serviceInfo.Banner != "" {
		banner := strings.ToLower(serviceInfo.Banner)
		for _, keyword := range bannerKeywords {
			if strings.Contains(banner, keyword) {
				return true
			}
		}
	}

	return false
}

// MarkAsWebService Web - API
func MarkAsWebService(host string, port int, serviceInfo *ServiceInfo) {
	cacheKey := fmt.Sprintf("%s:%d", host, port)

	webCacheMutex.Lock()
	defer webCacheMutex.Unlock()

	webServiceCache[cacheKey] = serviceInfo
}

// GetWebServiceInfo Web
func GetWebServiceInfo(host string, port int) (*ServiceInfo, bool) {
	cacheKey := fmt.Sprintf("%s:%d", host, port)

	webCacheMutex.RLock()
	defer webCacheMutex.RUnlock()

	serviceInfo, exists := webServiceCache[cacheKey]
	return serviceInfo, exists
}

// IsMarkedWebService Web
func IsMarkedWebService(host string, port int) bool {
	_, exists := GetWebServiceInfo(host, port)
	return exists
}

// ===============================
//
// ===============================

// -  host:port →
var (
	fingerprintCache      = make(map[string][]string)
	fingerprintCacheMutex sync.RWMutex
)

// SetFingerprints
func SetFingerprints(host string, port int, fingerprints []string) {
	if len(fingerprints) == 0 {
		return
	}

	cacheKey := fmt.Sprintf("%s:%d", host, port)

	fingerprintCacheMutex.Lock()
	defer fingerprintCacheMutex.Unlock()

	fingerprintCache[cacheKey] = fingerprints
}

// ===============================
// Web
// ===============================

// WebScanStrategy Web
type WebScanStrategy struct {
	*BaseScanStrategy
}

// NewWebScanStrategy Web
func NewWebScanStrategy() *WebScanStrategy {
	return &WebScanStrategy{
		BaseScanStrategy: NewBaseScanStrategy("Web", FilterWeb),
	}
}

// Name
func (s *WebScanStrategy) Name() string {
	return i18n.GetText("scan_strategy_web_name")
}

// Description
func (s *WebScanStrategy) Description() string {
	return i18n.GetText("scan_strategy_web_desc")
}

// Execute Web
func (s *WebScanStrategy) Execute(config *common.Config, state *common.State, info common.HostInfo, ch chan struct{}, wg *sync.WaitGroup) {
	//
	s.LogScanStart()

	//
	if err := s.ValidateConfiguration(); err != nil {
		common.LogError(err.Error())
		return
	}

	// URL
	targets := s.PrepareTargets(info, state)

	//
	s.LogPluginInfo(config)

	//
	ExecuteScanTasks(config, state, targets, s, ch, wg)
}

// PrepareTargets URL
func (s *WebScanStrategy) PrepareTargets(baseInfo common.HostInfo, state *common.State) []common.HostInfo {
	var targetInfos []common.HostInfo

	// StateURL
	urls := state.GetURLs()
	for _, urlStr := range urls {
		urlInfo := s.createTargetFromURL(baseInfo, urlStr)
		if urlInfo != nil {
			targetInfos = append(targetInfos, *urlInfo)
		}
	}

	// URLsbaseInfo.UrlbaseInfo.URL
	if len(targetInfos) == 0 && baseInfo.URL != "" {
		urlInfo := s.createTargetFromURL(baseInfo, baseInfo.URL)
		if urlInfo != nil {
			targetInfos = append(targetInfos, *urlInfo)
		}
	}

	return targetInfos
}

// createTargetFromURL URL
func (s *WebScanStrategy) createTargetFromURL(baseInfo common.HostInfo, urlStr string) *common.HostInfo {
	// URL
	if !strings.HasPrefix(urlStr, "http://") && !strings.HasPrefix(urlStr, "https://") {
		urlStr = "http://" + urlStr
	}

	// URLHostPort
	parsedURL, err := url.Parse(urlStr)
	if err != nil {
		common.LogError(i18n.Tr("url_parse_failed", urlStr, err))
		return nil
	}

	urlInfo := baseInfo
	urlInfo.URL = urlStr
	urlInfo.Host = parsedURL.Hostname()

	//
	portStr := parsedURL.Port()
	if portStr == "" {
		//
		if parsedURL.Scheme == "https" {
			urlInfo.Port = 443
		} else {
			urlInfo.Port = 80
		}
	} else {
		//
		var port int
		if _, err := fmt.Sscanf(portStr, "%d", &port); err == nil {
			urlInfo.Port = port
		} else {
			//
			if parsedURL.Scheme == "https" {
				urlInfo.Port = 443
			} else {
				urlInfo.Port = 80
			}
		}
	}

	// WebWeb
	MarkAsWebService(urlInfo.Host, urlInfo.Port, &ServiceInfo{Name: "http"})

	return &urlInfo
}
