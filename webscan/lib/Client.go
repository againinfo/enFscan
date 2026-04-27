package lib

import (
	"crypto/tls"
	"embed"
	"fmt"
	"net"
	"net/http"
	"net/url"
	"os"
	"strings"
	"time"

	"github.com/shadow1ng/fscan/common"
	"github.com/shadow1ng/fscan/common/proxy"
	"gopkg.in/yaml.v2"
)

const (
	// ProxyShortcutBurp Burp Suite
	ProxyShortcutBurp = "1"
	// ProxyShortcutSocks5 SOCKS5
	ProxyShortcutSocks5 = "2"
	// ProxyBurpURL Burp Suite
	ProxyBurpURL = "http://127.0.0.1:8080"
	// ProxySocks5URL SOCKS5
	ProxySocks5URL = "socks5://127.0.0.1:1080"
)

// HTTP
var (
	Client           *http.Client      // HTTP
	ClientNoRedirect *http.Client      // HTTP
	dialTimeout      = 5 * time.Second //
	keepAlive        = 5 * time.Second //
)

// Inithttp HTTP
func Inithttp(cfg *common.Config) error {
	// POC20
	pocNum := cfg.POC.Num
	if pocNum == 0 {
		pocNum = 20
	}

	// HTTP
	err := InitHTTPClient(pocNum, cfg.Network.HTTPProxy, cfg.Network.WebTimeout, cfg.Network.MaxRedirects, &cfg.Network)
	if err != nil {
		return fmt.Errorf("HTTP: %w", err)
	}
	return nil
}

// configureHTTPProxy HTTPSOCKS5HTTP
func configureHTTPProxy(tr *http.Transport, legacyProxy string, networkConfig *common.NetworkConfig) error {
	// SOCKS5
	if networkConfig.Socks5Proxy != "" {
		proxyConfig := &proxy.ProxyConfig{
			Type:    proxy.ProxyTypeSOCKS5,
			Timeout: time.Second * 10,
		}

		// SOCKS5 URL
		socks5URL := networkConfig.Socks5Proxy
		if !strings.HasPrefix(socks5URL, "socks5://") {
			socks5URL = "socks5://" + socks5URL
		}

		if parsedURL, err := url.Parse(socks5URL); err == nil {
			proxyConfig.Address = parsedURL.Host
			if parsedURL.User != nil {
				proxyConfig.Username = parsedURL.User.Username()
				if password, hasPassword := parsedURL.User.Password(); hasPassword {
					proxyConfig.Password = password
				}
			}
		} else {
			proxyConfig.Address = networkConfig.Socks5Proxy
		}

		proxyManager := proxy.NewProxyManager(proxyConfig)
		proxyDialer, err := proxyManager.GetDialer()
		if err != nil {
			return fmt.Errorf("SOCKS5: %w", err)
		}
		tr.DialContext = proxyDialer.DialContext
		return nil
	}

	// HTTPSOCKS5
	httpProxyURL := networkConfig.HTTPProxy
	if httpProxyURL == "" && legacyProxy != "" {
		// DownProxy
		httpProxyURL = legacyProxy
	}

	if httpProxyURL != "" {
		//
		if httpProxyURL == ProxyShortcutBurp {
			httpProxyURL = ProxyBurpURL
		} else if httpProxyURL == ProxyShortcutSocks5 {
			httpProxyURL = ProxySocks5URL
		} else if !strings.Contains(httpProxyURL, "://") {
			httpProxyURL = "http://127.0.0.1:" + httpProxyURL
		}

		//
		if !strings.HasPrefix(httpProxyURL, "socks5://") && !strings.HasPrefix(httpProxyURL, "http://") && !strings.HasPrefix(httpProxyURL, "https://") {
			return fmt.Errorf(": %s", httpProxyURL)
		}

		// URL
		parsedURL, err := url.Parse(httpProxyURL)
		if err != nil {
			return fmt.Errorf("URL: %w", err)
		}
		tr.Proxy = http.ProxyURL(parsedURL)
		return nil
	}

	//
	return nil
}

// InitHTTPClient HTTP
func InitHTTPClient(ThreadsNum int, DownProxy string, Timeout time.Duration, maxRedirects int, networkConfig *common.NetworkConfig) error {
	//
	dialer := &net.Dialer{
		Timeout:   dialTimeout,
		KeepAlive: keepAlive,
	}

	// Transport
	tr := &http.Transport{
		DialContext:         dialer.DialContext,
		MaxConnsPerHost:     100, // 100
		MaxIdleConns:        100, // 100
		MaxIdleConnsPerHost: 10,  // 10
		IdleConnTimeout:     keepAlive,
		TLSClientConfig:     &tls.Config{MinVersion: tls.VersionTLS10, InsecureSkipVerify: true},
		TLSHandshakeTimeout: 5 * time.Second,
		DisableKeepAlives:   false,
	}

	//
	if err := configureHTTPProxy(tr, DownProxy, networkConfig); err != nil {
		return err
	}

	// HTTP
	Client = &http.Client{
		Transport: tr,
		Timeout:   Timeout,
		CheckRedirect: func(req *http.Request, via []*http.Request) error {
			if len(via) >= maxRedirects {
				return http.ErrUseLastResponse //
			}
			return nil //
		},
	}

	// HTTP
	ClientNoRedirect = &http.Client{
		Transport:     tr,
		Timeout:       Timeout,
		CheckRedirect: func(req *http.Request, via []*http.Request) error { return http.ErrUseLastResponse },
	}

	return nil
}

// Poc
type Poc struct {
	Name   string  `yaml:"name"`   // POC
	Set    StrMap  `yaml:"set"`    //
	Sets   ListMap `yaml:"sets"`   //
	Rules  []Rules `yaml:"rules"`  //
	Groups RuleMap `yaml:"groups"` //
	Detail Detail  `yaml:"detail"` //
}

// MapSlice YAML
type MapSlice = yaml.MapSlice

// StrMap
type (
	StrMap []StrItem
	// ListMap
	ListMap []ListItem
	// RuleMap
	RuleMap []RuleItem
)

type (
	// StrItem
	StrItem struct {
		Key   string //
		Value string //
	}

	// ListItem
	ListItem struct {
		Key   string   //
		Value []string //
	}

	// RuleItem
	RuleItem struct {
		Key   string  //
		Value []Rules //
	}
)

// UnmarshalYAML StrMapYAML
func (r *StrMap) UnmarshalYAML(unmarshal func(interface{}) error) error {
	// MapSlice
	var tmp yaml.MapSlice
	if err := unmarshal(&tmp); err != nil {
		return err
	}

	// StrMap
	for _, one := range tmp {
		key, keyOk := one.Key.(string)
		value, valueOk := one.Value.(string)
		if !keyOk || !valueOk {
			return fmt.Errorf("StrMap: ")
		}
		*r = append(*r, StrItem{key, value})
	}

	return nil
}

// UnmarshalYAML RuleMapYAML
//
//   - unmarshal: YAML
//
//   - error:
func (r *RuleMap) UnmarshalYAML(unmarshal func(interface{}) error) error {
	// MapSlice
	var tmp1 yaml.MapSlice
	if err := unmarshal(&tmp1); err != nil {
		return err
	}

	//
	var tmp = make(map[string][]Rules)
	if err := unmarshal(&tmp); err != nil {
		return err
	}

	// RuleMap
	for _, one := range tmp1 {
		key, ok := one.Key.(string)
		if !ok {
			return fmt.Errorf("RuleMap: ")
		}
		value := tmp[key]
		*r = append(*r, RuleItem{key, value})
	}
	return nil
}

// UnmarshalYAML ListMapYAML
//
//   - unmarshal: YAML
//
//   - error:
func (r *ListMap) UnmarshalYAML(unmarshal func(interface{}) error) error {
	// YAML
	var tmp yaml.MapSlice
	if err := unmarshal(&tmp); err != nil {
		return err
	}

	// ListMap
	for _, one := range tmp {
		key, keyOk := one.Key.(string)
		if !keyOk {
			return fmt.Errorf("ListMap: ")
		}

		valueSlice, valueOk := one.Value.([]interface{})
		if !valueOk {
			return fmt.Errorf("ListMap: ")
		}

		var value []string
		//
		for _, val := range valueSlice {
			v := fmt.Sprintf("%v", val)
			value = append(value, v)
		}
		*r = append(*r, ListItem{key, value})
	}
	return nil
}

// Rules POC
type Rules struct {
	Method          string            `yaml:"method"`           // HTTP
	Path            string            `yaml:"path"`             //
	Headers         map[string]string `yaml:"headers"`          //
	Body            string            `yaml:"body"`             //
	Search          string            `yaml:"search"`           //
	FollowRedirects bool              `yaml:"follow_redirects"` //
	Expression      string            `yaml:"expression"`       //
	Continue        bool              `yaml:"continue"`         //
}

// Detail POC
type Detail struct {
	Author      string   `yaml:"author"`      // POC
	Links       []string `yaml:"links"`       //
	Description string   `yaml:"description"` // POC
	Version     string   `yaml:"version"`     // POC
}

// LoadMultiPoc POC
func LoadMultiPoc(Pocs embed.FS, pocname string) []*Poc {
	var pocs []*Poc
	// POC
	for _, f := range SelectPoc(Pocs, pocname) {
		if p, err := LoadPoc(f, Pocs); err == nil {
			pocs = append(pocs, p)
		} else {
			common.LogError(fmt.Sprintf("POC %s: %v", f, err))
		}
	}
	return pocs
}

// parsePocYAML POC YAML
func parsePocYAML(data []byte, fileName string) (*Poc, error) {
	// POC
	universalPoc, err := LoadUniversalPoc(fileName, data)
	if err != nil {
		return nil, fmt.Errorf("POC %s: %w", fileName, err)
	}

	// fscan
	poc, err := universalPoc.ToFscanPoc()
	if err != nil {
		return nil, fmt.Errorf("POC %s: %w", fileName, err)
	}

	return poc, nil
}

// LoadPoc POC
func LoadPoc(fileName string, Pocs embed.FS) (*Poc, error) {
	// POC
	yamlFile, err := Pocs.ReadFile("pocs/" + fileName)
	if err != nil {
		return nil, fmt.Errorf("POC %s: %w", fileName, err)
	}

	// YAML
	return parsePocYAML(yamlFile, fileName)
}

// SelectPoc POC
func SelectPoc(Pocs embed.FS, pocname string) []string {
	entries, err := Pocs.ReadDir("pocs")
	if err != nil {
		common.LogError(fmt.Sprintf("POC: %v", err))
	}

	var foundFiles []string
	// POC
	for _, entry := range entries {
		if strings.Contains(entry.Name(), pocname) {
			foundFiles = append(foundFiles, entry.Name())
		}
	}
	return foundFiles
}

// LoadPocbyPath POC
func LoadPocbyPath(fileName string) (*Poc, error) {
	// POC
	data, err := os.ReadFile(fileName)
	if err != nil {
		return nil, fmt.Errorf("POC %s: %w", fileName, err)
	}

	// YAML
	return parsePocYAML(data, fileName)
}
