//go:build (plugin_rsync || !plugin_selective) && go1.21

package services

import (
	"bufio"
	"context"
	"fmt"
	"io"
	"net"
	"strings"
	"time"

	"github.com/shadow1ng/fscan/common"
	"github.com/shadow1ng/fscan/common/i18n"
	"github.com/shadow1ng/fscan/plugins"
	"go.ciq.dev/go-rsync/rsync"
)

// RsyncPlugin Rsync
type RsyncPlugin struct {
	plugins.BasePlugin
}

func NewRsyncPlugin() *RsyncPlugin {
	return &RsyncPlugin{
		BasePlugin: plugins.NewBasePlugin("rsync"),
	}
}

func (p *RsyncPlugin) Scan(ctx context.Context, info *common.HostInfo, config *common.Config, state *common.State) *ScanResult {
	target := info.Target()

	if config.DisableBrute {
		return p.identifyService(ctx, info, config, state)
	}

	var findings []string

	//
	if result := p.testUnauthorizedAccess(ctx, info, config, state); result != nil && result.Success {
		common.LogSuccess(i18n.Tr("rsync_service", target, result.Banner))
		findings = append(findings, result.Banner)
	}

	//
	credentials := plugins.GenerateCredentials("rsync", config)
	if len(credentials) == 0 {
		if len(findings) > 0 {
			return &ScanResult{
				Success: true,
				Type:    plugins.ResultTypeService,
				Service: "rsync",
				Banner:  findings[0],
			}
		}
		return &ScanResult{
			Success: false,
			Service: "rsync",
			Error:   fmt.Errorf(""),
		}
	}

	//
	creds := make([]Credential, len(credentials))
	for i, c := range credentials {
		creds[i] = Credential{Username: c.Username, Password: c.Password}
	}

	//
	authFn := p.createAuthFunc(info, config, state)
	testConfig := DefaultConcurrentTestConfig(config)

	result := TestCredentialsConcurrently(ctx, creds, authFn, "rsync", testConfig)

	if result.Success {
		common.LogVuln(i18n.Tr("rsync_credential", target, result.Username, result.Password))
		return result
	}

	//
	if len(findings) > 0 {
		return &ScanResult{
			Success: true,
			Type:    plugins.ResultTypeService,
			Service: "rsync",
			Banner:  findings[0],
		}
	}

	return &ScanResult{
		Success: false,
		Service: "rsync",
	}
}

// createAuthFunc Rsync
func (p *RsyncPlugin) createAuthFunc(info *common.HostInfo, config *common.Config, state *common.State) AuthFunc {
	return func(ctx context.Context, cred Credential) *AuthResult {
		return p.doRsyncAuth(ctx, info, cred, config, state)
	}
}

// doRsyncAuth Rsync
func (p *RsyncPlugin) doRsyncAuth(ctx context.Context, info *common.HostInfo, cred Credential, config *common.Config, state *common.State) *AuthResult {
	//
	conn := p.connectToRsync(ctx, info, config, state)
	if conn == nil {
		return &AuthResult{
			Success:   false,
			ErrorType: ErrorTypeNetwork,
			Error:     fmt.Errorf("Rsync"),
		}
	}
	modules := p.getModules(conn, config)
	_ = conn.Close()

	if len(modules) == 0 {
		return &AuthResult{
			Success:   false,
			ErrorType: ErrorTypeUnknown,
			Error:     fmt.Errorf(""),
		}
	}

	//
	firstModuleLine := modules[0]
	firstModule := strings.Fields(firstModuleLine)[0]

	//  go-rsync
	address := fmt.Sprintf("%s:%d", info.Host, info.Port)
	dummyFS := &dummyStorage{}

	_, err := rsync.SocketClient(
		dummyFS,
		address,
		firstModule,
		"/",
		rsync.WithClientAuth(cred.Username, cred.Password),
	)

	if err != nil {
		state.IncrementTCPFailedPacketCount()
		errMsg := err.Error()
		if common.ContainsAny(errMsg, "auth", "password") {
			return &AuthResult{
				Success:   false,
				ErrorType: ErrorTypeAuth,
				Error:     err,
			}
		}
		return &AuthResult{
			Success:   false,
			ErrorType: classifyRsyncErrorType(err),
			Error:     err,
		}
	}

	state.IncrementTCPSuccessPacketCount()
	return &AuthResult{
		Success:   true,
		Conn:      &rsyncConnWrapper{},
		ErrorType: ErrorTypeUnknown,
		Error:     nil,
	}
}

// rsyncConnWrapper Rsyncio.Closer
type rsyncConnWrapper struct{}

func (w *rsyncConnWrapper) Close() error {
	return nil
}

// dummyStorage  FS
type dummyStorage struct{}

func (d *dummyStorage) Put(fileName string, content io.Reader, fileSize int64, metadata rsync.FileMetadata) (written int64, err error) {
	return 0, fmt.Errorf("not implemented")
}

func (d *dummyStorage) Delete(fileName string, mode rsync.FileMode) error {
	return fmt.Errorf("not implemented")
}

func (d *dummyStorage) List() (rsync.FileList, error) {
	return nil, fmt.Errorf("not implemented")
}

// classifyRsyncErrorType Rsync
func classifyRsyncErrorType(err error) ErrorType {
	if err == nil {
		return ErrorTypeUnknown
	}

	rsyncAuthErrors := []string{
		"auth",
		"password",
		"authentication failed",
		"access denied",
		"unauthorized",
		"invalid credentials",
	}

	return ClassifyError(err, rsyncAuthErrors, CommonNetworkErrors)
}

// testUnauthorizedAccess
func (p *RsyncPlugin) testUnauthorizedAccess(ctx context.Context, info *common.HostInfo, config *common.Config, state *common.State) *ScanResult {
	conn := p.connectToRsync(ctx, info, config, state)
	if conn == nil {
		return nil
	}
	defer func() { _ = conn.Close() }()

	modules := p.getModules(conn, config)

	if len(modules) > 0 {
		banner := fmt.Sprintf(" - : %s", strings.Join(modules, ", "))
		return &ScanResult{
			Success: true,
			Type:    plugins.ResultTypeService,
			Service: "rsync",
			Banner:  banner,
		}
	}

	return nil
}

// connectToRsync Rsync
func (p *RsyncPlugin) connectToRsync(ctx context.Context, info *common.HostInfo, config *common.Config, state *common.State) net.Conn {
	target := info.Target()

	connChan := make(chan net.Conn, 1)

	go func() {
		timeout := config.Timeout

		conn, err := common.WrapperTcpWithTimeout("tcp", target, timeout)
		if err != nil {
			state.IncrementTCPFailedPacketCount()
			connChan <- nil
			return
		}

		state.IncrementTCPSuccessPacketCount()
		_ = conn.SetDeadline(time.Now().Add(timeout))
		connChan <- conn
	}()

	select {
	case conn := <-connChan:
		return conn
	case <-ctx.Done():
		// context
		go func() {
			conn := <-connChan
			if conn != nil {
				_ = conn.Close()
			}
		}()
		return nil
	}
}

// getModules Rsync
func (p *RsyncPlugin) getModules(conn net.Conn, config *common.Config) []string {
	timeout := config.Timeout

	//
	_ = conn.SetReadDeadline(time.Now().Add(timeout))
	versionBuf := make([]byte, 256)
	n, err := conn.Read(versionBuf)
	if err != nil {
		return nil
	}
	_ = string(versionBuf[:n])

	//
	_ = conn.SetWriteDeadline(time.Now().Add(timeout))
	if _, err := conn.Write([]byte("@RSYNCD: 31.0\n")); err != nil {
		return nil
	}

	//
	_ = conn.SetWriteDeadline(time.Now().Add(timeout))
	if _, err := conn.Write([]byte("\n")); err != nil {
		return nil
	}

	_ = conn.SetReadDeadline(time.Now().Add(timeout))
	scanner := bufio.NewScanner(conn)

	var modules []string
	hasError := false

	for scanner.Scan() {
		line := strings.TrimSpace(scanner.Text())

		if line == "" {
			continue
		}

		if strings.HasPrefix(line, "@RSYNCD: EXIT") {
			break
		}

		if strings.HasPrefix(line, "@RSYNCD:") {
			continue
		}

		if strings.HasPrefix(line, "@ERROR:") {
			hasError = true
			break
		}

		modules = append(modules, line)
	}

	if hasError {
		return nil
	}

	return modules
}

// identifyService Rsync
func (p *RsyncPlugin) identifyService(ctx context.Context, info *common.HostInfo, config *common.Config, state *common.State) *ScanResult {
	target := info.Target()

	conn := p.connectToRsync(ctx, info, config, state)
	if conn == nil {
		return &ScanResult{
			Success: false,
			Service: "rsync",
			Error:   fmt.Errorf("Rsync"),
		}
	}
	defer func() { _ = conn.Close() }()

	timeout := config.Timeout

	_ = conn.SetWriteDeadline(time.Now().Add(timeout))
	if _, err := conn.Write([]byte("\n")); err != nil {
		return &ScanResult{
			Success: false,
			Service: "rsync",
			Error:   err,
		}
	}

	_ = conn.SetReadDeadline(time.Now().Add(timeout))
	response := make([]byte, 1024)
	n, err := conn.Read(response)
	if err != nil {
		return &ScanResult{
			Success: false,
			Service: "rsync",
			Error:   err,
		}
	}

	responseStr := string(response[:n])

	var banner string

	if strings.Contains(responseStr, "@RSYNCD") {
		lines := strings.Split(responseStr, "\n")
		for _, line := range lines {
			if strings.HasPrefix(line, "@RSYNCD:") {
				banner = fmt.Sprintf("Rsync (%s)", strings.TrimSpace(line))
				break
			}
		}
		if banner == "" {
			banner = "Rsync"
		}
	} else {
		return &ScanResult{
			Success: false,
			Service: "rsync",
			Error:   fmt.Errorf("Rsync"),
		}
	}

	common.LogSuccess(i18n.Tr("rsync_service", target, banner))

	return &ScanResult{
		Success: true,
		Type:    plugins.ResultTypeService,
		Service: "rsync",
		Banner:  banner,
	}
}

func init() {
	RegisterPluginWithPorts("rsync", func() Plugin {
		return NewRsyncPlugin()
	}, []int{873})
}
