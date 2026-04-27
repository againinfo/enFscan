//go:build (plugin_socks5proxy || !plugin_selective) && !no_local

package local

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"runtime"
	"strconv"
	"strings"
	"time"

	"github.com/shadow1ng/fscan/common"
	"github.com/shadow1ng/fscan/common/i18n"
	"github.com/shadow1ng/fscan/plugins"
)

// Socks5ProxyPlugin SOCKS5
//
// -
// - SOCKS5
// -
type Socks5ProxyPlugin struct {
	plugins.BasePlugin
	listener net.Listener
}

// NewSocks5ProxyPlugin SOCKS5
func NewSocks5ProxyPlugin() *Socks5ProxyPlugin {
	return &Socks5ProxyPlugin{
		BasePlugin: plugins.NewBasePlugin("socks5proxy"),
	}
}

// Scan SOCKS5 -
func (p *Socks5ProxyPlugin) Scan(ctx context.Context, info *common.HostInfo, config *common.Config, state *common.State) *plugins.Result {
	var output strings.Builder

	// config
	port := config.Socks5ProxyPort
	if port <= 0 {
		port = 1080 //
	}

	output.WriteString("=== SOCKS5 ===\n")
	output.WriteString(fmt.Sprintf(": %d\n", port))
	output.WriteString(fmt.Sprintf(": %s\n\n", runtime.GOOS))

	common.LogInfo(i18n.Tr("socks5_starting", port))

	// SOCKS5
	err := p.startSocks5Server(ctx, port, state)
	if err != nil {
		output.WriteString(fmt.Sprintf("SOCKS5: %v\n", err))
		return &plugins.Result{
			Success: false,
			Output:  output.String(),
			Error:   err,
		}
	}

	output.WriteString("✓ SOCKS5\n")
	common.LogSuccess(i18n.Tr("socks5_complete", port))

	return &plugins.Result{
		Success: true,
		Type:    plugins.ResultTypeService,
		Output:  output.String(),
		Error:   nil,
	}
}

// startSocks5Server SOCKS5 -
func (p *Socks5ProxyPlugin) startSocks5Server(ctx context.Context, port int, state *common.State) error {
	//
	listener, err := net.Listen("tcp", fmt.Sprintf("127.0.0.1:%d", port))
	if err != nil {
		return fmt.Errorf(": %w", err)
	}
	defer func() { _ = listener.Close() }()

	p.listener = listener
	common.LogSuccess(i18n.Tr("socks5_started", port))

	// SOCKS5
	state.SetSocks5ProxyActive(true)
	defer func() {
		//
		state.SetSocks5ProxyActive(false)
	}()

	//
	for {
		select {
		case <-ctx.Done():
			common.LogInfo(i18n.GetText("socks5_cancelled"))
			return ctx.Err()
		default:
		}

		//
		if tcpListener, ok := listener.(*net.TCPListener); ok {
			_ = tcpListener.SetDeadline(time.Now().Add(1 * time.Second))
		}

		conn, err := listener.Accept()
		if err != nil {
			//
			var netErr net.Error
			if errors.As(err, &netErr) && netErr.Timeout() {
				continue //
			}
			common.LogError(i18n.Tr("socks5_accept_failed", err))
			continue
		}

		//
		go p.handleClient(conn)
	}
}

// handleClient
func (p *Socks5ProxyPlugin) handleClient(clientConn net.Conn) {
	defer func() { _ = clientConn.Close() }()

	// SOCKS5
	if err := p.handleSocks5Handshake(clientConn); err != nil {
		common.LogError(i18n.Tr("socks5_handshake_failed", err))
		return
	}

	// SOCKS5
	targetConn, _, err := p.handleSocks5Request(clientConn)
	if err != nil {
		common.LogError(i18n.Tr("socks5_request_failed", err))
		return
	}
	defer func() { _ = targetConn.Close() }()

	common.LogSuccess(i18n.GetText("socks5_connected"))

	//
	p.relayData(clientConn, targetConn)
}

// handleSocks5Handshake SOCKS5
func (p *Socks5ProxyPlugin) handleSocks5Handshake(conn net.Conn) error {
	//
	buffer := make([]byte, 256)
	n, err := conn.Read(buffer)
	if err != nil {
		return fmt.Errorf(": %w", err)
	}

	if n < 3 || buffer[0] != 0x05 { // SOCKS5
		return fmt.Errorf("SOCKS")
	}

	//
	response := []byte{0x05, 0x00} // 5
	_, err = conn.Write(response)
	if err != nil {
		return fmt.Errorf(": %w", err)
	}

	return nil
}

// handleSocks5Request SOCKS5
func (p *Socks5ProxyPlugin) handleSocks5Request(clientConn net.Conn) (net.Conn, int, error) {
	//
	buffer := make([]byte, 256)
	n, err := clientConn.Read(buffer)
	if err != nil {
		return nil, 0, fmt.Errorf(": %w", err)
	}

	if n < 7 || buffer[0] != 0x05 {
		return nil, 0, fmt.Errorf("SOCKS5")
	}

	cmd := buffer[1]
	if cmd != 0x01 { // CONNECT
		//
		response := []byte{0x05, 0x07, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00}
		_, _ = clientConn.Write(response)
		return nil, 0, fmt.Errorf(": %d", cmd)
	}

	//
	addrType := buffer[3]
	var targetHost string
	var targetPort int

	switch addrType {
	case 0x01: // IPv4
		if n < 10 {
			return nil, 0, fmt.Errorf("IPv4")
		}
		targetHost = fmt.Sprintf("%d.%d.%d.%d", buffer[4], buffer[5], buffer[6], buffer[7])
		targetPort = int(buffer[8])<<8 + int(buffer[9])
	case 0x03: //
		if n < 5 {
			return nil, 0, fmt.Errorf("")
		}
		domainLen := int(buffer[4])
		if n < 5+domainLen+2 {
			return nil, 0, fmt.Errorf("")
		}
		targetHost = string(buffer[5 : 5+domainLen])
		targetPort = int(buffer[5+domainLen])<<8 + int(buffer[5+domainLen+1])
	case 0x04: // IPv6
		if n < 22 {
			return nil, 0, fmt.Errorf("IPv6")
		}
		// IPv6
		targetHost = net.IP(buffer[4:20]).String()
		targetPort = int(buffer[20])<<8 + int(buffer[21])
	default:
		//
		response := []byte{0x05, 0x08, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00}
		_, _ = clientConn.Write(response)
		return nil, 0, fmt.Errorf(": %d", addrType)
	}

	//
	targetAddr := net.JoinHostPort(targetHost, strconv.Itoa(int(targetPort)))
	targetConn, err := net.DialTimeout("tcp", targetAddr, 10*time.Second)
	if err != nil {
		//
		response := []byte{0x05, 0x05, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00}
		_, _ = clientConn.Write(response)
		return nil, 0, fmt.Errorf(": %w", err)
	}

	// targetConn
	localAddr, ok := targetConn.LocalAddr().(*net.TCPAddr)
	if !ok {
		return nil, 0, fmt.Errorf("")
	}
	localPort := localAddr.Port

	//
	response := make([]byte, 10)
	response[0] = 0x05 // SOCKS
	response[1] = 0x00 //
	response[2] = 0x00 //
	response[3] = 0x01 // IPv4
	// 127.0.0.1:localPort
	copy(response[4:8], []byte{127, 0, 0, 1})
	response[8] = byte(localPort >> 8)
	response[9] = byte(localPort & 0xff)

	_, err = clientConn.Write(response)
	if err != nil {
		_ = targetConn.Close()
		return nil, 0, fmt.Errorf(": %w", err)
	}

	common.LogDebug(fmt.Sprintf(": %s", targetAddr))
	return targetConn, localPort, nil
}

// relayData
func (p *Socks5ProxyPlugin) relayData(clientConn, targetConn net.Conn) {
	done := make(chan struct{}, 2)

	//
	go func() {
		defer func() { done <- struct{}{} }()
		_, _ = io.Copy(targetConn, clientConn)
		_ = targetConn.Close()
	}()

	//
	go func() {
		defer func() { done <- struct{}{} }()
		_, _ = io.Copy(clientConn, targetConn)
		_ = clientConn.Close()
	}()

	//
	<-done
}

func init() {
	RegisterLocalPlugin("socks5proxy", func() Plugin {
		return NewSocks5ProxyPlugin()
	})
}
