package proxy

import (
	"bufio"
	"context"
	"encoding/base64"
	"fmt"
	"net"
	"net/http"
	"sync/atomic"
	"time"
)

// httpDialer HTTP
type httpDialer struct {
	config   *ProxyConfig
	stats    *ProxyStats
	baseDial *net.Dialer
}

func (h *httpDialer) Dial(network, address string) (net.Conn, error) {
	return h.DialContext(context.Background(), network, address)
}

func (h *httpDialer) DialContext(ctx context.Context, network, address string) (net.Conn, error) {
	start := time.Now()
	atomic.AddInt64(&h.stats.TotalConnections, 1)

	// HTTP
	proxyConn, err := h.baseDial.DialContext(ctx, NetworkTCP, h.config.Address)
	if err != nil {
		atomic.AddInt64(&h.stats.FailedConnections, 1)
		h.stats.LastError = err.Error()
		return nil, NewProxyError(ErrTypeConnection, ErrMsgHTTPConnFailed, ErrCodeHTTPConnFailed, err)
	}

	// CONNECT
	if err := h.sendConnectRequest(proxyConn, address); err != nil {
		_ = proxyConn.Close() // Close
		atomic.AddInt64(&h.stats.FailedConnections, 1)
		h.stats.LastError = err.Error()
		return nil, err
	}

	duration := time.Since(start)
	h.stats.LastConnectTime = start
	atomic.AddInt64(&h.stats.ActiveConnections, 1)
	h.updateAverageConnectTime(duration)

	return &trackedConn{
		Conn:  proxyConn,
		stats: h.stats,
	}, nil
}

// sendConnectRequest HTTP CONNECT
func (h *httpDialer) sendConnectRequest(conn net.Conn, address string) error {
	// CONNECT
	req := fmt.Sprintf(HTTPConnectRequestFormat, address, address)

	//
	if h.config.Username != "" {
		auth := base64.StdEncoding.EncodeToString(
			[]byte(h.config.Username + AuthSeparator + h.config.Password))
		req += fmt.Sprintf(HTTPAuthHeaderFormat, auth)
	}

	req += HTTPRequestEndFormat

	//
	if err := conn.SetWriteDeadline(time.Now().Add(h.config.Timeout)); err != nil {
		return NewProxyError(ErrTypeTimeout, ErrMsgHTTPSetWriteTimeout, ErrCodeHTTPSetWriteTimeout, err)
	}

	//
	if _, err := conn.Write([]byte(req)); err != nil {
		return NewProxyError(ErrTypeConnection, ErrMsgHTTPSendConnectFail, ErrCodeHTTPSendConnectFail, err)
	}

	//
	if err := conn.SetReadDeadline(time.Now().Add(h.config.Timeout)); err != nil {
		return NewProxyError(ErrTypeTimeout, ErrMsgHTTPSetReadTimeout, ErrCodeHTTPSetReadTimeout, err)
	}

	//
	resp, err := http.ReadResponse(bufio.NewReader(conn), nil)
	if err != nil {
		return NewProxyError(ErrTypeProtocol, ErrMsgHTTPReadRespFailed, ErrCodeHTTPReadRespFailed, err)
	}

	//
	if resp.StatusCode != HTTPStatusOK {
		// CONNECT
		_ = resp.Body.Close() // Close
		return NewProxyError(ErrTypeAuth,
			fmt.Sprintf(ErrMsgHTTPProxyAuthFailed, resp.StatusCode), ErrCodeHTTPProxyAuthFailed, nil)
	}

	// CONNECTresp.Body
	// TCP
	// HTTP CONNECT200

	// deadline
	_ = conn.SetDeadline(time.Time{})

	return nil
}

// updateAverageConnectTime
func (h *httpDialer) updateAverageConnectTime(duration time.Duration) {
	//
	if h.stats.AverageConnectTime == 0 {
		h.stats.AverageConnectTime = duration
	} else {
		h.stats.AverageConnectTime = (h.stats.AverageConnectTime + duration) / 2
	}
}
