package proxy

import (
	"context"
	"fmt"
	"net"
	"net/url"
	"sync"
	"sync/atomic"
	"time"

	"golang.org/x/net/proxy"
)

// manager
type manager struct {
	config *ProxyConfig
	stats  *ProxyStats
	mu     sync.RWMutex

	//
	dialerCache map[string]Dialer
	cacheExpiry time.Time
	cacheMu     sync.RWMutex
}

// NewProxyManager
func NewProxyManager(config *ProxyConfig) ProxyManager {
	if config == nil {
		config = DefaultProxyConfig()
	}

	//
	AutoConfigureProxy(config)

	m := &manager{
		config: config,
		stats: &ProxyStats{
			ProxyType:    config.Type.String(),
			ProxyAddress: config.Address,
		},
		dialerCache: make(map[string]Dialer),
		cacheExpiry: time.Now().Add(DefaultCacheExpiry),
	}

	//  SOCKS5 ""
	//
	if config.Type == ProxyTypeSOCKS5 && !IsProxyProbed() {
		SetProxyProbed(true)
		dialer, err := m.createSOCKS5Dialer()
		if err == nil {
			reliable := ProbeProxyBehavior(dialer, config.Timeout)
			SetProxyReliable(reliable)
		}
	}

	return m
}

// GetDialer
func (m *manager) GetDialer() (Dialer, error) {
	m.mu.RLock()
	config := m.config
	m.mu.RUnlock()

	switch config.Type {
	case ProxyTypeNone:
		return m.createDirectDialer(), nil
	case ProxyTypeSOCKS5:
		return m.createSOCKS5Dialer()
	case ProxyTypeHTTP, ProxyTypeHTTPS:
		return m.createHTTPDialer()
	default:
		return nil, NewProxyError(ErrTypeConfig, ErrMsgUnsupportedProxyType, ErrCodeUnsupportedProxyType, nil)
	}
}

// GetTLSDialer TLS
func (m *manager) GetTLSDialer() (TLSDialer, error) {
	dialer, err := m.GetDialer()
	if err != nil {
		return nil, err
	}

	return &tlsDialerWrapper{
		dialer: dialer,
		config: m.config,
		stats:  m.stats,
	}, nil
}

// UpdateConfig
func (m *manager) UpdateConfig(config *ProxyConfig) error {
	if config == nil {
		return NewProxyError(ErrTypeConfig, ErrMsgEmptyConfig, ErrCodeEmptyConfig, nil)
	}

	m.mu.Lock()
	defer m.mu.Unlock()

	m.config = config
	m.stats.ProxyType = config.Type.String()
	m.stats.ProxyAddress = config.Address

	//
	AutoConfigureProxy(config)

	//
	m.cacheMu.Lock()
	m.dialerCache = make(map[string]Dialer)
	m.cacheExpiry = time.Now().Add(DefaultCacheExpiry)
	m.cacheMu.Unlock()

	return nil
}

// Close
func (m *manager) Close() error {
	m.cacheMu.Lock()
	defer m.cacheMu.Unlock()

	m.dialerCache = make(map[string]Dialer)
	return nil
}

// Stats
func (m *manager) Stats() *ProxyStats {
	m.mu.RLock()
	defer m.mu.RUnlock()

	//
	statsCopy := *m.stats
	return &statsCopy
}

// createDirectDialer
func (m *manager) createDirectDialer() Dialer {
	return &directDialer{
		timeout:   m.config.Timeout,
		localAddr: m.config.LocalAddr,
		stats:     m.stats,
	}
}

// createSOCKS5Dialer SOCKS5
func (m *manager) createSOCKS5Dialer() (Dialer, error) {
	//
	cacheKey := fmt.Sprintf(CacheKeySOCKS5, m.config.Address)
	m.cacheMu.RLock()
	if time.Now().Before(m.cacheExpiry) {
		if cached, exists := m.dialerCache[cacheKey]; exists {
			m.cacheMu.RUnlock()
			return cached, nil
		}
	}
	m.cacheMu.RUnlock()

	//
	proxyURL := fmt.Sprintf(SOCKS5URLFormat, m.config.Address)
	if m.config.Username != "" {
		proxyURL = fmt.Sprintf(SOCKS5URLAuthFormat,
			m.config.Username, m.config.Password, m.config.Address)
	}

	u, err := url.Parse(proxyURL)
	if err != nil {
		return nil, NewProxyError(ErrTypeConfig, ErrMsgSOCKS5ParseFailed, ErrCodeSOCKS5ParseFailed, err)
	}

	//
	baseDial := &net.Dialer{
		Timeout:   m.config.Timeout,
		KeepAlive: m.config.KeepAlive,
	}

	// SOCKS5
	var auth *proxy.Auth
	if u.User != nil {
		auth = &proxy.Auth{
			User: u.User.Username(),
		}
		if password, hasPassword := u.User.Password(); hasPassword {
			auth.Password = password
		}
	}

	socksDialer, err := proxy.SOCKS5(NetworkTCP, u.Host, auth, baseDial)
	if err != nil {
		return nil, NewProxyError(ErrTypeConnection, ErrMsgSOCKS5CreateFailed, ErrCodeSOCKS5CreateFailed, err)
	}

	dialer := &socks5Dialer{
		dialer: socksDialer,
		config: m.config,
		stats:  m.stats,
	}

	//
	m.cacheMu.Lock()
	m.dialerCache[cacheKey] = dialer
	m.cacheExpiry = time.Now().Add(DefaultCacheExpiry)
	m.cacheMu.Unlock()

	return dialer, nil
}

// createHTTPDialer HTTP
func (m *manager) createHTTPDialer() (Dialer, error) {
	//
	cacheKey := fmt.Sprintf(CacheKeyHTTP, m.config.Address)
	m.cacheMu.RLock()
	if time.Now().Before(m.cacheExpiry) {
		if cached, exists := m.dialerCache[cacheKey]; exists {
			m.cacheMu.RUnlock()
			return cached, nil
		}
	}
	m.cacheMu.RUnlock()

	dialer := &httpDialer{
		config: m.config,
		stats:  m.stats,
		baseDial: &net.Dialer{
			Timeout:   m.config.Timeout,
			KeepAlive: m.config.KeepAlive,
		},
	}

	//
	m.cacheMu.Lock()
	m.dialerCache[cacheKey] = dialer
	m.cacheExpiry = time.Now().Add(DefaultCacheExpiry)
	m.cacheMu.Unlock()

	return dialer, nil
}

// directDialer
type directDialer struct {
	timeout   time.Duration
	localAddr string // IP
	stats     *ProxyStats
}

func (d *directDialer) Dial(network, address string) (net.Conn, error) {
	return d.DialContext(context.Background(), network, address)
}

func (d *directDialer) DialContext(ctx context.Context, network, address string) (net.Conn, error) {
	start := time.Now()
	atomic.AddInt64(&d.stats.TotalConnections, 1)

	dialer := &net.Dialer{
		Timeout: d.timeout,
	}

	//  LocalAddr
	if d.localAddr != "" {
		if ip := net.ParseIP(d.localAddr); ip != nil {
			dialer.LocalAddr = &net.TCPAddr{IP: ip}
		}
	}

	conn, err := dialer.DialContext(ctx, network, address)

	duration := time.Since(start)
	d.stats.LastConnectTime = start

	if err != nil {
		atomic.AddInt64(&d.stats.FailedConnections, 1)
		d.stats.LastError = err.Error()
		return nil, NewProxyError(ErrTypeConnection, ErrMsgDirectConnFailed, ErrCodeDirectConnFailed, err)
	}

	atomic.AddInt64(&d.stats.ActiveConnections, 1)
	d.updateAverageConnectTime(duration)

	return &trackedConn{
		Conn:  conn,
		stats: d.stats,
	}, nil
}

// socks5Dialer SOCKS5
type socks5Dialer struct {
	dialer proxy.Dialer
	config *ProxyConfig
	stats  *ProxyStats
}

func (s *socks5Dialer) Dial(network, address string) (net.Conn, error) {
	return s.DialContext(context.Background(), network, address)
}

func (s *socks5Dialer) DialContext(ctx context.Context, network, address string) (net.Conn, error) {
	start := time.Now()
	atomic.AddInt64(&s.stats.TotalConnections, 1)

	//
	dialCtx, cancel := context.WithTimeout(ctx, s.config.Timeout)
	defer cancel()

	// goroutine
	connChan := make(chan struct {
		conn net.Conn
		err  error
	}, 1)

	go func() {
		conn, err := s.dialer.Dial(network, address)
		select {
		case <-dialCtx.Done():
			if conn != nil {
				_ = conn.Close() // contextClose
			}
		case connChan <- struct {
			conn net.Conn
			err  error
		}{conn, err}:
		}
	}()

	select {
	case <-dialCtx.Done():
		atomic.AddInt64(&s.stats.FailedConnections, 1)
		s.stats.LastError = dialCtx.Err().Error()
		return nil, NewProxyError(ErrTypeTimeout, ErrMsgSOCKS5ConnTimeout, ErrCodeSOCKS5ConnTimeout, dialCtx.Err())
	case result := <-connChan:
		duration := time.Since(start)
		s.stats.LastConnectTime = start

		if result.err != nil {
			atomic.AddInt64(&s.stats.FailedConnections, 1)
			s.stats.LastError = result.err.Error()
			return nil, NewProxyError(ErrTypeConnection, ErrMsgSOCKS5ConnFailed, ErrCodeSOCKS5ConnFailed, result.err)
		}

		atomic.AddInt64(&s.stats.ActiveConnections, 1)
		s.updateAverageConnectTime(duration)

		return &trackedConn{
			Conn:  result.conn,
			stats: s.stats,
		}, nil
	}
}

// updateAverageConnectTime
func (d *directDialer) updateAverageConnectTime(duration time.Duration) {
	//
	if d.stats.AverageConnectTime == 0 {
		d.stats.AverageConnectTime = duration
	} else {
		d.stats.AverageConnectTime = (d.stats.AverageConnectTime + duration) / 2
	}
}

func (s *socks5Dialer) updateAverageConnectTime(duration time.Duration) {
	//
	if s.stats.AverageConnectTime == 0 {
		s.stats.AverageConnectTime = duration
	} else {
		s.stats.AverageConnectTime = (s.stats.AverageConnectTime + duration) / 2
	}
}

// ProbeProxyBehavior ""
//
//	true false
//
// -  →
// -  →
// -  →
// -  →
// -  →
func ProbeProxyBehavior(dialer Dialer, timeout time.Duration) bool {
	//  RFC 5737  IP (TEST-NET-1) +
	// 192.0.2.1
	testAddr := "192.0.2.1:65533"

	ctx, cancel := context.WithTimeout(context.Background(), timeout)
	defer cancel()

	conn, err := dialer.DialContext(ctx, "tcp", testAddr)
	if err != nil {
		//  =
		return true
	}
	defer conn.Close()

	// ""
	//

	//
	_ = conn.SetWriteDeadline(time.Now().Add(100 * time.Millisecond))
	_, writeErr := conn.Write([]byte("PROBE\r\n"))

	if writeErr != nil {
		//  =
		//
		return true
	}

	//
	_ = conn.SetReadDeadline(time.Now().Add(300 * time.Millisecond))
	buf := make([]byte, 64)
	n, readErr := conn.Read(buf)

	if readErr != nil {
		//  =
		//
		// reset, refused
		return true
	}

	//  =
	if n > 0 {
		return false
	}

	//  = EOF
	return true
}
