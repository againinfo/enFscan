package services

import (
	"context"
	"database/sql"
	"fmt"
	"io"
	"sync"
	"time"

	"github.com/shadow1ng/fscan/common"
	"github.com/shadow1ng/fscan/plugins"
)

/*
credential_tester.go -


1. goroutine context
2.  worker
3. 20+


-
-  context
-
*/

// =============================================================================
//
// =============================================================================

// ErrorType
type ErrorType int

const (
	ErrorTypeAuth    ErrorType = iota //  -
	ErrorTypeNetwork                  //  -
	ErrorTypeUnknown                  //
)

// =============================================================================
//
// =============================================================================

// AuthResult
type AuthResult struct {
	Success   bool
	Conn      io.Closer //
	ErrorType ErrorType
	Error     error
}

// AuthFunc
//
//	Conn
type AuthFunc func(ctx context.Context, cred Credential) *AuthResult

// ErrorClassifier
type ErrorClassifier func(err error) ErrorType

// =============================================================================
//  goroutine
// =============================================================================

// TestSingleCredential
//
//	context
func TestSingleCredential(ctx context.Context, cred Credential, authFn AuthFunc) *AuthResult {
	resultChan := make(chan *AuthResult, 1)

	go func() {
		result := authFn(ctx, cred)
		resultChan <- result
	}()

	select {
	case result := <-resultChan:
		return result
	case <-ctx.Done():
		// context  goroutine
		//
		go func() {
			result := <-resultChan
			if result != nil && result.Conn != nil {
				_ = result.Conn.Close()
			}
		}()
		return &AuthResult{
			Success:   false,
			ErrorType: ErrorTypeNetwork,
			Error:     ctx.Err(),
		}
	}
}

// =============================================================================
//
// =============================================================================

// ConcurrentTestConfig
type ConcurrentTestConfig struct {
	Concurrency             int           //  10
	MaxRetries              int           //  3
	RetryDelay              time.Duration //  1s
	MaxConsecutiveNetErrors int           //  5
}

// DefaultConcurrentTestConfig
func DefaultConcurrentTestConfig(config *common.Config) ConcurrentTestConfig {
	concurrency := config.ModuleThreadNum
	if concurrency <= 0 {
		concurrency = 10
	}
	return ConcurrentTestConfig{
		Concurrency: concurrency,
		MaxRetries:  3,
		RetryDelay:  time.Second,
	}
}

// TestCredentialsConcurrently
//
//	worker
func TestCredentialsConcurrently(
	ctx context.Context,
	credentials []Credential,
	authFn AuthFunc,
	serviceName string,
	testConfig ConcurrentTestConfig,
) *ScanResult {
	if len(credentials) == 0 {
		return &ScanResult{
			Success: false,
			Service: serviceName,
			Error:   fmt.Errorf(""),
		}
	}

	//
	concurrency := testConfig.Concurrency
	if concurrency > len(credentials) {
		concurrency = len(credentials)
	}

	//  context -  worker
	cancelCtx, cancel := context.WithCancel(ctx)
	defer cancel()

	//
	credChan := make(chan Credential, len(credentials))
	resultChan := make(chan *ScanResult, concurrency)

	//
	for _, cred := range credentials {
		credChan <- cred
	}
	close(credChan)

	//  workers
	var wg sync.WaitGroup
	for i := 0; i < concurrency; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			workerTestCredentials(cancelCtx, credChan, resultChan, authFn, serviceName, testConfig)
		}()
	}

	//  worker
	go func() {
		wg.Wait()
		close(resultChan)
	}()

	//
	for result := range resultChan {
		if result != nil && result.Success {
			cancel() //  worker
			return result
		}
	}

	//  context
	if ctx.Err() != nil {
		return &ScanResult{
			Success: false,
			Service: serviceName,
			Error:   ctx.Err(),
		}
	}

	return &ScanResult{
		Type:    plugins.ResultTypeCredential, //
		Success: false,
		Service: serviceName,
		Error:   fmt.Errorf(""),
	}
}

// workerTestCredentials worker
func workerTestCredentials(
	ctx context.Context,
	credChan <-chan Credential,
	resultChan chan<- *ScanResult,
	authFn AuthFunc,
	serviceName string,
	testConfig ConcurrentTestConfig,
) {
	for cred := range credChan {
		//
		select {
		case <-ctx.Done():
			return
		default:
		}

		//
		result := testCredentialWithRetry(ctx, cred, authFn, serviceName, testConfig)
		if result != nil && result.Success {
			resultChan <- result
			return
		}
	}
}

// testCredentialWithRetry
func testCredentialWithRetry(
	ctx context.Context,
	cred Credential,
	authFn AuthFunc,
	serviceName string,
	testConfig ConcurrentTestConfig,
) *ScanResult {
	for attempt := 0; attempt < testConfig.MaxRetries; attempt++ {
		//
		select {
		case <-ctx.Done():
			return nil
		default:
		}

		//
		result := TestSingleCredential(ctx, cred, authFn)

		if result.Success && result.Conn != nil {
			//
			_ = result.Conn.Close()
			return &ScanResult{
				Type:     plugins.ResultTypeCredential,
				Success:  true,
				Service:  serviceName,
				Username: cred.Username,
				Password: cred.Password,
			}
		}

		//
		switch result.ErrorType {
		case ErrorTypeAuth:
			//
			return nil
		case ErrorTypeNetwork, ErrorTypeUnknown:
			//
			if attempt < testConfig.MaxRetries-1 {
				select {
				case <-ctx.Done():
					return nil
				case <-time.After(testConfig.RetryDelay):
					//
				}
			}
		}
	}
	return nil
}

// =============================================================================
//
// =============================================================================

// CommonNetworkErrors
var CommonNetworkErrors = []string{
	"connection reset by peer",
	"connection refused",
	"timeout",
	"network unreachable",
	"broken pipe",
	"no route to host",
	"connection timed out",
	"i/o timeout",
	"connection aborted",
	"host is down",
}

// CommonAuthErrors
var CommonAuthErrors = []string{
	"unable to authenticate",
	"authentication failed",
	"permission denied",
	"access denied",
	"invalid credentials",
	"bad password",
	"login incorrect",
}

// ClassifyError
func ClassifyError(err error, authKeywords, networkKeywords []string) ErrorType {
	if err == nil {
		return ErrorTypeUnknown
	}

	errStr := err.Error()

	//
	for _, keyword := range authKeywords {
		if containsIgnoreCase(errStr, keyword) {
			return ErrorTypeAuth
		}
	}

	//
	for _, keyword := range networkKeywords {
		if containsIgnoreCase(errStr, keyword) {
			return ErrorTypeNetwork
		}
	}

	return ErrorTypeUnknown
}

// containsIgnoreCase
func containsIgnoreCase(s, substr string) bool {
	return len(s) >= len(substr) &&
		(s == substr ||
			len(substr) == 0 ||
			findIgnoreCase(s, substr) >= 0)
}

// findIgnoreCase
func findIgnoreCase(s, substr string) int {
	if len(substr) == 0 {
		return 0
	}
	if len(substr) > len(s) {
		return -1
	}
	for i := 0; i <= len(s)-len(substr); i++ {
		if matchIgnoreCase(s[i:i+len(substr)], substr) {
			return i
		}
	}
	return -1
}

// matchIgnoreCase
func matchIgnoreCase(a, b string) bool {
	if len(a) != len(b) {
		return false
	}
	for i := 0; i < len(a); i++ {
		ca, cb := a[i], b[i]
		if ca >= 'A' && ca <= 'Z' {
			ca += 'a' - 'A'
		}
		if cb >= 'A' && cb <= 'Z' {
			cb += 'a' - 'A'
		}
		if ca != cb {
			return false
		}
	}
	return true
}

// =============================================================================
//
// =============================================================================

// SQLDBWrapper  sql.DB  io.Closer
//
//	MySQLPostgreSQLMSSQLOracle
type SQLDBWrapper struct {
	*sql.DB
}

func (w *SQLDBWrapper) Close() error {
	return w.DB.Close()
}
