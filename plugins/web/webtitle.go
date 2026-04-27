//go:build plugin_webtitle || !plugin_selective

package web

import (
	"context"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"regexp"
	"strings"
	"unicode/utf8"

	"github.com/shadow1ng/fscan/common"
	"github.com/shadow1ng/fscan/core"
	"github.com/shadow1ng/fscan/plugins"
	WebScan "github.com/shadow1ng/fscan/webscan"
	"github.com/shadow1ng/fscan/webscan/fingerprint"
	"github.com/shadow1ng/fscan/webscan/lib"
)

var (
	titleRegex      = regexp.MustCompile(`(?i)<title[^>]*>([^<]+)</title>`)
	whitespaceRegex = regexp.MustCompile(`\s+`)
)

// WebTitlePlugin Web
type WebTitlePlugin struct {
	plugins.BasePlugin
}

// NewWebTitlePlugin WebTitle
func NewWebTitlePlugin() *WebTitlePlugin {
	return &WebTitlePlugin{
		BasePlugin: plugins.NewBasePlugin("webtitle"),
	}
}

// Scan WebTitle
func (p *WebTitlePlugin) Scan(ctx context.Context, info *common.HostInfo, config *common.Config, state *common.State) *WebScanResult {
	title, status, length, server, fingerprints, url, err := p.getWebTitle(ctx, info, config)
	if err != nil {
		return &WebScanResult{
			Success: false,
			Error:   err,
		}
	}

	// URL code: len: title: server: []
	titleDisplay := title
	if titleDisplay == "" {
		titleDisplay = "None"
	}
	msg := fmt.Sprintf("%-30s code:%-3d len:%-5d title:%-20s", url, status, length, titleDisplay)
	if server != "" {
		msg += fmt.Sprintf(" server:%s", server)
	}
	if len(fingerprints) > 0 {
		msg += fmt.Sprintf(" %v", fingerprints)
	}

	//
	if len(fingerprints) > 0 {
		common.LogSuccess(msg)
	} else {
		common.LogInfo(msg)
	}

	return &WebScanResult{
		Type:         plugins.ResultTypeWeb,
		Success:      true,
		Title:        title,
		Status:       status,
		Server:       server,
		Fingerprints: fingerprints,
	}
}

func (p *WebTitlePlugin) getWebTitle(ctx context.Context, info *common.HostInfo, config *common.Config) (string, int, int, string, []string, string, error) {
	//
	protocol := p.detectProtocol(info, config)
	baseURL := fmt.Sprintf("%s://%s:%d", protocol, info.Host, info.Port)

	// URL
	var displayURL string
	if (protocol == "https" && info.Port == 443) || (protocol == "http" && info.Port == 80) {
		displayURL = fmt.Sprintf("%s://%s", protocol, info.Host)
	} else {
		displayURL = baseURL
	}

	req, err := http.NewRequestWithContext(ctx, "GET", baseURL, nil)
	if err != nil {
		return "", 0, 0, "", nil, displayURL, err
	}

	req.Header.Set("User-Agent", "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36")

	// Client
	resp, err := lib.ClientNoRedirect.Do(req)
	if err != nil {
		return "", 0, 0, "", nil, displayURL, err
	}

	body, err := io.ReadAll(resp.Body)
	_ = resp.Body.Close()
	contentLen := len(body)
	if contentLen <= 0 && err != nil {
		return "", resp.StatusCode, 0, resp.Header.Get("Server"), nil, displayURL, err
	}

	//
	var checkDataList []WebScan.CheckDatas
	checkDataList = append(checkDataList, WebScan.CheckDatas{
		Body:    body,
		Headers: p.formatHeaders(resp.Header),
		Favicon: p.fetchFaviconHash(baseURL),
	})

	title := p.extractTitle(string(body))
	statusCode := resp.StatusCode
	server := resp.Header.Get("Server")

	// 3xx
	if statusCode >= 300 && statusCode < 400 {
		location := resp.Header.Get("Location")
		if location != "" {
			// URL
			redirectURL := p.resolveRedirectURL(baseURL, location)
			if redirectURL != "" {
				//
				reqRedirect, err := http.NewRequestWithContext(ctx, "GET", redirectURL, nil)
				if err == nil {
					reqRedirect.Header.Set("User-Agent", "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36")
					respRedirect, err := lib.Client.Do(reqRedirect)
					if err == nil {
						bodyRedirect, _ := io.ReadAll(respRedirect.Body)
						_ = respRedirect.Body.Close()

						if len(bodyRedirect) > 0 {
							//
							checkDataList = append(checkDataList, WebScan.CheckDatas{
								Body:    bodyRedirect,
								Headers: p.formatHeaders(respRedirect.Header),
								Favicon: p.fetchFaviconHash(redirectURL),
							})

							//
							if title == "" {
								title = p.extractTitle(string(bodyRedirect))
							}
						}
					}
				}
			}
		}
	}

	//
	fingerprints := p.identifyFingerprintsMulti(info, baseURL, checkDataList, config)

	return title, statusCode, contentLen, server, fingerprints, displayURL, nil
}

// resolveRedirectURL URL
func (p *WebTitlePlugin) resolveRedirectURL(baseURL, location string) string {
	// URL
	if strings.HasPrefix(location, "http://") || strings.HasPrefix(location, "https://") {
		return location
	}

	// URL
	base, err := url.Parse(baseURL)
	if err != nil {
		return ""
	}

	//
	ref, err := url.Parse(location)
	if err != nil {
		return ""
	}

	// URL
	return base.ResolveReference(ref).String()
}

// identifyFingerprintsMulti
func (p *WebTitlePlugin) identifyFingerprintsMulti(info *common.HostInfo, baseURL string, checkDataList []WebScan.CheckDatas, config *common.Config) []string {
	//
	fingerprints := WebScan.InfoCheck(baseURL, &checkDataList)

	//
	if len(fingerprints) > 0 {
		core.SetFingerprints(info.Host, info.Port, fingerprints)
	}

	// POC
	if !config.POC.Full && !config.POC.Disabled {
		p.triggerPocScan(info, fingerprints, config)
	}

	return fingerprints
}

// triggerPocScan POC
func (p *WebTitlePlugin) triggerPocScan(info *common.HostInfo, fingerprints []string, config *common.Config) {
	target := info.Target()

	//
	if len(fingerprints) == 0 {
		common.LogDebug(fmt.Sprintf("WebTitle %s POC", target))
		return
	}

	// CDN/WAF
	if cdnName := matchCDNorWAF(fingerprints); cdnName != "" {
		common.LogDebug(fmt.Sprintf("WebTitle %s %sPOC", target, cdnName))
		return
	}

	// POC
	common.LogDebug(fmt.Sprintf("WebTitle %s POC: %v", target, fingerprints))
	info.Info = fingerprints
	WebScan.WebScan(info, config)
}

// formatHeaders  HTTP Header
func (p *WebTitlePlugin) formatHeaders(headers http.Header) string {
	var builder strings.Builder
	for name, values := range headers {
		for _, value := range values {
			builder.WriteString(fmt.Sprintf("%s: %s\n", name, value))
		}
	}
	return builder.String()
}

// detectProtocol HTTP/HTTPS
func (p *WebTitlePlugin) detectProtocol(info *common.HostInfo, config *common.Config) string {
	host := info.Host
	port := info.Port

	serviceInfo, exists := core.GetWebServiceInfo(host, port)

	if exists {
		//
		if protocol, ok := serviceInfo.Extras["protocol"]; ok {
			return protocol
		}

		// https/ssl/tls
		// "http"-u
		serviceName := strings.ToLower(serviceInfo.Name)
		if common.ContainsAny(serviceName, "https", "ssl", "tls") {
			// Extras
			if serviceInfo.Extras == nil {
				serviceInfo.Extras = make(map[string]string)
			}
			serviceInfo.Extras["protocol"] = "https"
			return "https"
		}
	}

	// TLS
	// -u"http"
	detected := core.DetectHTTPScheme(host, port, config)
	if detected != "" {
		//
		if exists {
			if serviceInfo.Extras == nil {
				serviceInfo.Extras = make(map[string]string)
			}
			serviceInfo.Extras["protocol"] = detected
		}
		return detected
	}

	// HTTPfallback
	return "http"
}

func (p *WebTitlePlugin) extractTitle(html string) string {
	matches := titleRegex.FindStringSubmatch(html)

	if len(matches) > 1 {
		title := strings.TrimSpace(matches[1])
		title = whitespaceRegex.ReplaceAllString(title, " ")

		if len(title) > 100 {
			title = title[:100] + "..."
		}

		if utf8.ValidString(title) {
			return title
		}
	}

	return ""
}

// fetchFaviconHash  favicon.ico  hash
func (p *WebTitlePlugin) fetchFaviconHash(baseURL string) fingerprint.FaviconHashes {
	//  favicon URL
	u, err := url.Parse(baseURL)
	if err != nil {
		return fingerprint.FaviconHashes{}
	}
	faviconURL := fmt.Sprintf("%s://%s/favicon.ico", u.Scheme, u.Host)

	//  favicon
	req, err := http.NewRequest("GET", faviconURL, nil)
	if err != nil {
		return fingerprint.FaviconHashes{}
	}
	req.Header.Set("User-Agent", "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36")

	resp, err := lib.Client.Do(req)
	if err != nil {
		return fingerprint.FaviconHashes{}
	}
	defer func() { _ = resp.Body.Close() }()

	//
	if resp.StatusCode != http.StatusOK {
		return fingerprint.FaviconHashes{}
	}

	//  favicon
	data, err := io.ReadAll(io.LimitReader(resp.Body, 1<<20)) //  1MB
	if err != nil || len(data) == 0 {
		return fingerprint.FaviconHashes{}
	}

	return fingerprint.CalculateFaviconHashes(data)
}

func init() {
	RegisterWebPlugin("webtitle", func() WebPlugin {
		return NewWebTitlePlugin()
	})
}
