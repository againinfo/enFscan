package proxy

import (
	"context"
	"crypto/tls"
	"net"
	"time"
)

// ProxyType
//
//nolint:revive //
type ProxyType int

const (
	// ProxyTypeNone
	ProxyTypeNone ProxyType = iota
	// ProxyTypeHTTP HTTP
	ProxyTypeHTTP
	// ProxyTypeHTTPS HTTPS
	ProxyTypeHTTPS
	// ProxyTypeSOCKS5 SOCKS5
	ProxyTypeSOCKS5
)

// String
func (pt ProxyType) String() string {
	switch pt {
	case ProxyTypeNone:
		return ProxyTypeStringNone
	case ProxyTypeHTTP:
		return ProxyTypeStringHTTP
	case ProxyTypeHTTPS:
		return ProxyTypeStringHTTPS
	case ProxyTypeSOCKS5:
		return ProxyTypeStringSOCKS5
	default:
		return ProxyTypeStringUnknown
	}
}

// ProxyConfig
//
//nolint:revive //
type ProxyConfig struct {
	Type         ProxyType     `json:"type"`
	Address      string        `json:"address"`
	Username     string        `json:"username,omitempty"`
	Password     string        `json:"password,omitempty"`
	LocalAddr    string        `json:"local_addr,omitempty"` // IPVPN
	Timeout      time.Duration `json:"timeout"`
	MaxRetries   int           `json:"max_retries"`
	KeepAlive    time.Duration `json:"keep_alive"`
	IdleTimeout  time.Duration `json:"idle_timeout"`
	MaxIdleConns int           `json:"max_idle_conns"`
}

// DefaultProxyConfig
func DefaultProxyConfig() *ProxyConfig {
	return &ProxyConfig{
		Type:         ProxyTypeNone,
		Timeout:      DefaultProxyTimeout,
		MaxRetries:   DefaultProxyMaxRetries,
		KeepAlive:    DefaultProxyKeepAlive,
		IdleTimeout:  DefaultProxyIdleTimeout,
		MaxIdleConns: DefaultProxyMaxIdleConns,
	}
}

// Dialer
type Dialer interface {
	Dial(network, address string) (net.Conn, error)
	DialContext(ctx context.Context, network, address string) (net.Conn, error)
}

// TLSDialer TLS
type TLSDialer interface {
	Dialer
	DialTLS(network, address string, config *tls.Config) (net.Conn, error)
	DialTLSContext(ctx context.Context, network, address string, config *tls.Config) (net.Conn, error)
}

// ProxyManager
//
//nolint:revive //
type ProxyManager interface {
	GetDialer() (Dialer, error)
	GetTLSDialer() (TLSDialer, error)
	UpdateConfig(config *ProxyConfig) error
	Close() error
	Stats() *ProxyStats //
}

// ProxyStats
//
//nolint:revive //
type ProxyStats struct {
	TotalConnections   int64         `json:"total_connections"`
	ActiveConnections  int64         `json:"active_connections"`
	FailedConnections  int64         `json:"failed_connections"`
	AverageConnectTime time.Duration `json:"average_connect_time"`
	LastConnectTime    time.Time     `json:"last_connect_time"`
	LastError          string        `json:"last_error,omitempty"`
	ProxyType          string        `json:"proxy_type"`
	ProxyAddress       string        `json:"proxy_address"`
}

// ProxyError
//
//nolint:revive //
type ProxyError struct {
	Type    string `json:"type"`
	Message string `json:"message"`
	Code    int    `json:"code"`
	Cause   error  `json:"cause,omitempty"`
}

func (e *ProxyError) Error() string {
	if e.Cause != nil {
		return e.Message + ": " + e.Cause.Error()
	}
	return e.Message
}

// NewProxyError
func NewProxyError(errType, message string, code int, cause error) *ProxyError {
	return &ProxyError{
		Type:    errType,
		Message: message,
		Code:    code,
		Cause:   cause,
	}
}

// constants.go
