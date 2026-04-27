package common

/*
network.go -

API
*/

import (
	"context"
	"fmt"
	"net"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"time"

	"github.com/shadow1ng/fscan/common/proxy"
)

// =============================================================================
//
// =============================================================================

var (
	globalProxyOnce    sync.Once
	globalProxyDialer  proxy.Dialer
	globalProxyInitErr error
)

// getGlobalDialer
func getGlobalDialer(timeout time.Duration) (proxy.Dialer, error) {
	globalProxyOnce.Do(func() {
		//
		config := createProxyConfig(timeout)

		//
		manager := proxy.NewProxyManager(config)

		//
		globalProxyDialer, globalProxyInitErr = manager.GetDialer()
	})

	return globalProxyDialer, globalProxyInitErr
}

// =============================================================================
//
// =============================================================================

// parseProxyURL URL
func parseProxyURL(proxyURL, fallback string) (host, username, password string) {
	parsedURL, err := url.Parse(proxyURL)
	if err != nil {
		return fallback, "", ""
	}
	host = parsedURL.Host
	if parsedURL.User != nil {
		username = parsedURL.User.Username()
		password, _ = parsedURL.User.Password()
	}
	return
}

// createProxyConfig
func createProxyConfig(timeout time.Duration) *proxy.ProxyConfig {
	fv := GetFlagVars()
	config := proxy.DefaultProxyConfig()
	config.Timeout = timeout
	config.LocalAddr = fv.Iface // IP

	// SOCKS5
	if fv.Socks5Proxy != "" {
		config.Type = proxy.ProxyTypeSOCKS5
		//
		socks5URL := fv.Socks5Proxy
		if !strings.HasPrefix(socks5URL, "socks5://") {
			socks5URL = "socks5://" + socks5URL
		}
		config.Address, config.Username, config.Password = parseProxyURL(socks5URL, fv.Socks5Proxy)
		return config
	}

	// HTTP
	if fv.HTTPProxy != "" {
		if strings.HasPrefix(fv.HTTPProxy, "https://") {
			config.Type = proxy.ProxyTypeHTTPS
		} else {
			config.Type = proxy.ProxyTypeHTTP
		}
		config.Address, config.Username, config.Password = parseProxyURL(fv.HTTPProxy, fv.HTTPProxy)
		return config
	}

	//
	config.Type = proxy.ProxyTypeNone
	return config
}

// =============================================================================
// TCP
// =============================================================================

// WrapperTcpWithTimeout TCP
// SOCKS5HTTP
//
//nolint:revive //
func WrapperTcpWithTimeout(network, address string, timeout time.Duration) (net.Conn, error) {
	//  -
	if canSend, reason := CanSendPacket(); !canSend {
		LogError(fmt.Sprintf("TCP %s : %s", address, reason))
		return nil, fmt.Errorf(": %s", reason)
	}

	//
	dialer, err := getGlobalDialer(timeout)
	if err != nil {
		LogError(fmt.Sprintf(": %v", err))
		GetGlobalState().IncrementTCPFailedPacketCount()
		return nil, err
	}

	//
	conn, err := dialer.DialContext(context.Background(), network, address)

	// TCP -
	if err != nil {
		GetGlobalState().IncrementTCPFailedPacketCount()
		LogDebug(fmt.Sprintf(" %s : %v", address, err))
		return nil, err
	}

	//
	GetGlobalState().IncrementTCPSuccessPacketCount()

	return conn, nil
}

// SafeTCPDial TCP
// WrapperTcpWithTimeout
func SafeTCPDial(address string, timeout time.Duration) (net.Conn, error) {
	return WrapperTcpWithTimeout("tcp", address, timeout)
}

// =============================================================================
// HTTP
// =============================================================================

// IsProxyEnabled proxy
func IsProxyEnabled() bool {
	return proxy.IsProxyEnabled()
}

// IsProxyReliable
func IsProxyReliable() bool {
	return proxy.IsProxyReliable()
}

// SafeHTTPDo HTTP
func SafeHTTPDo(client *http.Client, req *http.Request) (*http.Response, error) {
	//
	if canSend, reason := CanSendPacket(); !canSend {
		LogError(fmt.Sprintf("HTTP %s : %s", req.URL.String(), reason))
		return nil, fmt.Errorf(": %s", reason)
	}

	// HTTP
	resp, err := client.Do(req)

	// TCP (HTTPTCP)
	if err != nil {
		GetGlobalState().IncrementTCPFailedPacketCount()
	} else {
		GetGlobalState().IncrementTCPSuccessPacketCount()
	}

	return resp, err
}
