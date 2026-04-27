package proxy

import (
	"time"
)

/*
constants.go -

common/proxy
*/

// =============================================================================
//  (Types.go)
// =============================================================================

const (
	// ProxyTypeStringNone  -
	ProxyTypeStringNone = "none"
	// ProxyTypeStringHTTP HTTP
	ProxyTypeStringHTTP = "http"
	// ProxyTypeStringHTTPS HTTPS
	ProxyTypeStringHTTPS = "https"
	// ProxyTypeStringSOCKS5 SOCKS5
	ProxyTypeStringSOCKS5 = "socks5"
	// ProxyTypeStringUnknown
	ProxyTypeStringUnknown = "unknown"
)

// =============================================================================
//  (Types.go)
// =============================================================================

const (
	// DefaultProxyTimeout  -
	DefaultProxyTimeout = 30 * time.Second
	// DefaultProxyMaxRetries
	DefaultProxyMaxRetries = 3
	// DefaultProxyKeepAlive
	DefaultProxyKeepAlive = 30 * time.Second
	// DefaultProxyIdleTimeout
	DefaultProxyIdleTimeout = 90 * time.Second
	// DefaultProxyMaxIdleConns
	DefaultProxyMaxIdleConns = 10
)

// =============================================================================
//  (Types.go)
// =============================================================================

const (
	// ErrTypeConfig  -
	ErrTypeConfig = "config_error"
	// ErrTypeConnection
	ErrTypeConnection = "connection_error"
	// ErrTypeAuth
	ErrTypeAuth = "auth_error"
	// ErrTypeTimeout
	ErrTypeTimeout = "timeout_error"
	// ErrTypeProtocol
	ErrTypeProtocol = "protocol_error"
)

// =============================================================================
//  (Manager.go)
// =============================================================================

const (
	// DefaultCacheExpiry  -
	DefaultCacheExpiry = 5 * time.Minute
)

// =============================================================================
//  (Manager.go)
// =============================================================================

const (
	// ErrCodeUnsupportedProxyType Manager -
	ErrCodeUnsupportedProxyType = 1001
	// ErrCodeEmptyConfig
	ErrCodeEmptyConfig = 1002

	// ErrCodeSOCKS5ParseFailed SOCKS5 -
	ErrCodeSOCKS5ParseFailed = 2001
	// ErrCodeSOCKS5CreateFailed
	ErrCodeSOCKS5CreateFailed = 2002

	// ErrCodeDirectConnFailed  -
	ErrCodeDirectConnFailed = 3001
	// ErrCodeSOCKS5ConnTimeout SOCKS5
	ErrCodeSOCKS5ConnTimeout = 3002
	// ErrCodeSOCKS5ConnFailed SOCKS5
	ErrCodeSOCKS5ConnFailed = 3003

	// ErrCodeHTTPConnFailed HTTP -
	ErrCodeHTTPConnFailed = 4001
	// ErrCodeHTTPSetWriteTimeout
	ErrCodeHTTPSetWriteTimeout = 4002
	// ErrCodeHTTPSendConnectFail CONNECT
	ErrCodeHTTPSendConnectFail = 4003
	// ErrCodeHTTPSetReadTimeout
	ErrCodeHTTPSetReadTimeout = 4004
	// ErrCodeHTTPReadRespFailed
	ErrCodeHTTPReadRespFailed = 4005
	// ErrCodeHTTPProxyAuthFailed
	ErrCodeHTTPProxyAuthFailed = 4006

	// ErrCodeTLSTCPConnFailed TLS - TCP
	ErrCodeTLSTCPConnFailed = 5001
	// ErrCodeTLSHandshakeFailed TLS
	ErrCodeTLSHandshakeFailed = 5002
)

// =============================================================================
// HTTP (HTTPDialer.go)
// =============================================================================

const (
	// HTTPStatusOK HTTP - 200
	HTTPStatusOK = 200

	// HTTPVersion HTTP - HTTP
	HTTPVersion = "HTTP/1.1"
	// HTTPMethodConnect CONNECT
	HTTPMethodConnect = "CONNECT"

	// HTTPHeaderHost HTTP - Host
	HTTPHeaderHost = "Host"
	// HTTPHeaderProxyAuth Proxy-Authorization
	HTTPHeaderProxyAuth = "Proxy-Authorization"
	// HTTPHeaderAuthBasic Basic
	HTTPHeaderAuthBasic = "Basic"
)

// =============================================================================
//  ()
// =============================================================================

const (
	// NetworkTCP  - TCP
	NetworkTCP = "tcp"

	// ProxyProtocolSOCKS5  - SOCKS5
	ProxyProtocolSOCKS5 = "socks5"

	// AuthSeparator  -
	AuthSeparator = ":"
)

// =============================================================================
//
// =============================================================================

const (
	// ErrMsgUnsupportedProxyType Manager -
	ErrMsgUnsupportedProxyType = ""
	// ErrMsgEmptyConfig
	ErrMsgEmptyConfig = ""

	// ErrMsgSOCKS5ParseFailed SOCKS5 -
	ErrMsgSOCKS5ParseFailed = "SOCKS5"
	// ErrMsgSOCKS5CreateFailed
	ErrMsgSOCKS5CreateFailed = "SOCKS5"
	// ErrMsgSOCKS5ConnTimeout
	ErrMsgSOCKS5ConnTimeout = "SOCKS5"
	// ErrMsgSOCKS5ConnFailed
	ErrMsgSOCKS5ConnFailed = "SOCKS5"

	// ErrMsgDirectConnFailed  -
	ErrMsgDirectConnFailed = ""

	// ErrMsgHTTPConnFailed HTTP -
	ErrMsgHTTPConnFailed = "HTTP"
	// ErrMsgHTTPSetWriteTimeout
	ErrMsgHTTPSetWriteTimeout = ""
	// ErrMsgHTTPSendConnectFail CONNECT
	ErrMsgHTTPSendConnectFail = "CONNECT"
	// ErrMsgHTTPSetReadTimeout
	ErrMsgHTTPSetReadTimeout = ""
	// ErrMsgHTTPReadRespFailed
	ErrMsgHTTPReadRespFailed = "HTTP"
	// ErrMsgHTTPProxyAuthFailed
	ErrMsgHTTPProxyAuthFailed = "HTTP: %d"

	// ErrMsgTLSTCPConnFailed TLS - TCP
	ErrMsgTLSTCPConnFailed = "TCP"
	// ErrMsgTLSHandshakeFailed TLS
	ErrMsgTLSHandshakeFailed = "TLS"
)

// =============================================================================
//  (Manager.go)
// =============================================================================

const (
	// CacheKeySOCKS5  - SOCKS5
	CacheKeySOCKS5 = "socks5_%s"
	// CacheKeyHTTP HTTP
	CacheKeyHTTP = "http_%s"
)

// =============================================================================
//  ()
// =============================================================================

const (
	// SOCKS5URLFormat SOCKS5 URL -
	SOCKS5URLFormat = "socks5://%s"
	// SOCKS5URLAuthFormat SOCKS5 URL
	SOCKS5URLAuthFormat = "socks5://%s:%s@%s"

	// HTTPConnectRequestFormat HTTP CONNECT - CONNECT
	HTTPConnectRequestFormat = "CONNECT %s HTTP/1.1\r\nHost: %s\r\n"
	// HTTPAuthHeaderFormat
	HTTPAuthHeaderFormat = "Proxy-Authorization: Basic %s\r\n"
	// HTTPRequestEndFormat
	HTTPRequestEndFormat = "\r\n"
)
