package proxy

import (
	"sync/atomic"
)

var (
	// proxyEnabled
	proxyEnabled atomic.Bool

	// socks5Standard SOCKS5
	socks5Standard atomic.Bool

	// proxyInitialized
	proxyInitialized atomic.Bool

	// proxyReliable
	proxyReliable atomic.Bool

	// proxyProbed
	proxyProbed atomic.Bool
)

// SetProxyEnabled
func SetProxyEnabled(enabled bool) {
	proxyEnabled.Store(enabled)
}

// SetSOCKS5Standard SOCKS5
func SetSOCKS5Standard(standard bool) {
	socks5Standard.Store(standard)
}

// SetProxyInitialized
func SetProxyInitialized(initialized bool) {
	proxyInitialized.Store(initialized)
}

// IsProxyEnabled
func IsProxyEnabled() bool {
	return proxyEnabled.Load()
}

// SetProxyReliable
func SetProxyReliable(reliable bool) {
	proxyReliable.Store(reliable)
}

// IsProxyReliable
func IsProxyReliable() bool {
	return proxyReliable.Load()
}

// SetProxyProbed
func SetProxyProbed(probed bool) {
	proxyProbed.Store(probed)
}

// IsProxyProbed
func IsProxyProbed() bool {
	return proxyProbed.Load()
}

// AutoConfigureProxy
func AutoConfigureProxy(config *ProxyConfig) {
	if config == nil || config.Type == ProxyTypeNone {
		SetProxyEnabled(false)
		SetSOCKS5Standard(false)
		SetProxyInitialized(false)
		SetProxyReliable(true) //
		return
	}

	//
	SetProxyEnabled(true)

	// SOCKS5
	if config.Type == ProxyTypeSOCKS5 {
		SetSOCKS5Standard(false)
		//
		if !IsProxyProbed() {
			SetProxyReliable(true) //  ProbeProxyBehavior
		}
	}

	// HTTP/HTTPS
	if config.Type == ProxyTypeHTTP || config.Type == ProxyTypeHTTPS {
		SetSOCKS5Standard(true)
		SetProxyReliable(true)
	}
}
