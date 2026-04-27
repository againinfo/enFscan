package services

import (
	"context"
	"errors"
	"io"
	"sync/atomic"
	"testing"
	"time"
)

/*
credential_tester_test.go -


1.  -  vs
2.  -
3.  -
4. context  -  goroutine


-
-
*/

// =============================================================================
//
// =============================================================================

// TestClassifyError_AuthErrors
func TestClassifyError_AuthErrors(t *testing.T) {
	testCases := []struct {
		name     string
		err      error
		expected ErrorType
	}{
		{"", errors.New("authentication failed"), ErrorTypeAuth},
		{"", errors.New("permission denied"), ErrorTypeAuth},
		{"", errors.New("Access Denied"), ErrorTypeAuth},
		{"", errors.New("Bad Password"), ErrorTypeAuth},
		{"", errors.New("LOGIN INCORRECT"), ErrorTypeAuth},
		{"", errors.New("Invalid Credentials"), ErrorTypeAuth},
		{"", errors.New("unable to authenticate"), ErrorTypeAuth},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			result := ClassifyError(tc.err, CommonAuthErrors, CommonNetworkErrors)
			if result != tc.expected {
				t.Errorf(" ErrorTypeAuth,  %v", result)
			}
		})
	}
}

// TestClassifyError_NetworkErrors
func TestClassifyError_NetworkErrors(t *testing.T) {
	testCases := []struct {
		name     string
		err      error
		expected ErrorType
	}{
		{"", errors.New("connection reset by peer"), ErrorTypeNetwork},
		{"", errors.New("connection refused"), ErrorTypeNetwork},
		{"", errors.New("timeout"), ErrorTypeNetwork},
		{"", errors.New("network unreachable"), ErrorTypeNetwork},
		{"", errors.New("broken pipe"), ErrorTypeNetwork},
		{"", errors.New("no route to host"), ErrorTypeNetwork},
		{"IO", errors.New("i/o timeout"), ErrorTypeNetwork},
		{"", errors.New("host is down"), ErrorTypeNetwork},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			result := ClassifyError(tc.err, CommonAuthErrors, CommonNetworkErrors)
			if result != tc.expected {
				t.Errorf(" ErrorTypeNetwork,  %v", result)
			}
		})
	}
}

// TestClassifyError_Priority
func TestClassifyError_Priority(t *testing.T) {
	//  "authentication failed"  "timeout"
	mixedErr := errors.New("authentication failed due to timeout")
	result := ClassifyError(mixedErr, CommonAuthErrors, CommonNetworkErrors)

	//
	if result != ErrorTypeAuth {
		t.Errorf(" ErrorTypeAuth %v", result)
	}
}

// TestClassifyError_EdgeCases
func TestClassifyError_EdgeCases(t *testing.T) {
	t.Run("nil error", func(t *testing.T) {
		result := ClassifyError(nil, CommonAuthErrors, CommonNetworkErrors)
		if result != ErrorTypeUnknown {
			t.Errorf("nil error  Unknown,  %v", result)
		}
	})

	t.Run("", func(t *testing.T) {
		result := ClassifyError(errors.New("something weird happened"), CommonAuthErrors, CommonNetworkErrors)
		if result != ErrorTypeUnknown {
			t.Errorf(" Unknown,  %v", result)
		}
	})

	t.Run("", func(t *testing.T) {
		result := ClassifyError(errors.New("authentication failed"), nil, nil)
		if result != ErrorTypeUnknown {
			t.Errorf(" Unknown,  %v", result)
		}
	})
}

// =============================================================================
//
// =============================================================================

// TestContainsIgnoreCase
func TestContainsIgnoreCase(t *testing.T) {
	testCases := []struct {
		s        string
		substr   string
		expected bool
	}{
		//
		{"hello world", "world", true},
		{"HELLO WORLD", "world", true},
		{"hello world", "WORLD", true},
		{"Hello World", "LLO", true},

		//
		{"hello world", "xyz", false},
		{"hello", "hello world", false},

		//
		{"", "", true},
		{"hello", "", true},
		{"", "a", false},
		{"a", "a", true},
	}

	for _, tc := range testCases {
		t.Run(tc.s+"_"+tc.substr, func(t *testing.T) {
			result := containsIgnoreCase(tc.s, tc.substr)
			if result != tc.expected {
				t.Errorf("containsIgnoreCase(%q, %q) = %v,  %v",
					tc.s, tc.substr, result, tc.expected)
			}
		})
	}
}

// TestMatchIgnoreCase
func TestMatchIgnoreCase(t *testing.T) {
	testCases := []struct {
		a, b     string
		expected bool
	}{
		{"hello", "hello", true},
		{"HELLO", "hello", true},
		{"Hello", "hElLo", true},
		{"hello", "world", false},
		{"hello", "hell", false},
		{"", "", true},
	}

	for _, tc := range testCases {
		t.Run(tc.a+"_"+tc.b, func(t *testing.T) {
			result := matchIgnoreCase(tc.a, tc.b)
			if result != tc.expected {
				t.Errorf("matchIgnoreCase(%q, %q) = %v,  %v",
					tc.a, tc.b, result, tc.expected)
			}
		})
	}
}

// =============================================================================
//
// =============================================================================

// mockConn
type mockConn struct {
	closed atomic.Bool
}

func (c *mockConn) Close() error {
	c.closed.Store(true)
	return nil
}

// TestTestCredentialsConcurrently_EarlyExit
func TestTestCredentialsConcurrently_EarlyExit(t *testing.T) {
	// 1005
	credentials := make([]Credential, 100)
	for i := range credentials {
		credentials[i] = Credential{Username: "user", Password: "pass" + string(rune('0'+i%10))}
	}

	var testedCount atomic.Int32
	successPassword := "pass5"

	//
	authFn := func(ctx context.Context, cred Credential) *AuthResult {
		testedCount.Add(1)
		time.Sleep(10 * time.Millisecond) //

		if cred.Password == successPassword {
			return &AuthResult{
				Success: true,
				Conn:    &mockConn{},
			}
		}
		return &AuthResult{
			Success:   false,
			ErrorType: ErrorTypeAuth,
		}
	}

	config := ConcurrentTestConfig{
		Concurrency: 5,
		MaxRetries:  1,
		RetryDelay:  time.Millisecond,
	}

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	result := TestCredentialsConcurrently(ctx, credentials, authFn, "test", config)

	if !result.Success {
		t.Fatal("")
	}

	// 100
	tested := testedCount.Load()
	if tested >= 100 {
		t.Errorf(" %d 100", tested)
	}
	t.Logf(" %d ", tested)
}

// TestTestCredentialsConcurrently_EmptyCredentials
func TestTestCredentialsConcurrently_EmptyCredentials(t *testing.T) {
	authFn := func(ctx context.Context, cred Credential) *AuthResult {
		return &AuthResult{Success: false}
	}

	config := ConcurrentTestConfig{
		Concurrency: 5,
		MaxRetries:  1,
	}

	result := TestCredentialsConcurrently(context.Background(), nil, authFn, "test", config)

	if result.Success {
		t.Error("")
	}
	if result.Error == nil {
		t.Error("")
	}
}

// TestTestCredentialsConcurrently_ContextCancel context
func TestTestCredentialsConcurrently_ContextCancel(t *testing.T) {
	credentials := make([]Credential, 100)
	for i := range credentials {
		credentials[i] = Credential{Username: "user", Password: "pass"}
	}

	authFn := func(ctx context.Context, cred Credential) *AuthResult {
		//
		select {
		case <-ctx.Done():
			return &AuthResult{
				Success:   false,
				ErrorType: ErrorTypeNetwork,
				Error:     ctx.Err(),
			}
		case <-time.After(100 * time.Millisecond):
			return &AuthResult{
				Success:   false,
				ErrorType: ErrorTypeAuth,
			}
		}
	}

	config := ConcurrentTestConfig{
		Concurrency: 5,
		MaxRetries:  1,
	}

	// 50ms
	ctx, cancel := context.WithTimeout(context.Background(), 50*time.Millisecond)
	defer cancel()

	result := TestCredentialsConcurrently(ctx, credentials, authFn, "test", config)

	if result.Success {
		t.Error("context")
	}
}

// =============================================================================
//
// =============================================================================

// TestTestSingleCredential_Success
func TestTestSingleCredential_Success(t *testing.T) {
	conn := &mockConn{}
	authFn := func(ctx context.Context, cred Credential) *AuthResult {
		return &AuthResult{
			Success: true,
			Conn:    conn,
		}
	}

	cred := Credential{Username: "admin", Password: "admin"}
	result := TestSingleCredential(context.Background(), cred, authFn)

	if !result.Success {
		t.Error("")
	}
	if result.Conn == nil {
		t.Error("")
	}
}

// TestTestSingleCredential_ContextCancel context
func TestTestSingleCredential_ContextCancel(t *testing.T) {
	conn := &mockConn{}
	authStarted := make(chan struct{})

	authFn := func(ctx context.Context, cred Credential) *AuthResult {
		close(authStarted)
		//
		time.Sleep(200 * time.Millisecond)
		return &AuthResult{
			Success: true,
			Conn:    conn,
		}
	}

	ctx, cancel := context.WithCancel(context.Background())

	//
	go func() {
		<-authStarted
		time.Sleep(10 * time.Millisecond)
		cancel()
	}()

	cred := Credential{Username: "admin", Password: "admin"}
	result := TestSingleCredential(ctx, cred, authFn)

	// context
	if result.Success {
		t.Error("context")
	}

	//
	time.Sleep(300 * time.Millisecond)

	//
	if !conn.closed.Load() {
		t.Error("")
	}
}

// =============================================================================
//
// =============================================================================

// TestRetryLogic_NetworkErrorRetries
func TestRetryLogic_NetworkErrorRetries(t *testing.T) {
	var attempts atomic.Int32

	authFn := func(ctx context.Context, cred Credential) *AuthResult {
		count := attempts.Add(1)
		if count < 3 {
			return &AuthResult{
				Success:   false,
				ErrorType: ErrorTypeNetwork,
				Error:     errors.New("connection timeout"),
			}
		}
		// 3
		return &AuthResult{
			Success: true,
			Conn:    &mockConn{},
		}
	}

	cred := Credential{Username: "admin", Password: "admin"}
	config := ConcurrentTestConfig{
		Concurrency: 1,
		MaxRetries:  3,
		RetryDelay:  time.Millisecond,
	}

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	result := TestCredentialsConcurrently(ctx, []Credential{cred}, authFn, "test", config)

	if !result.Success {
		t.Error("")
	}
	if attempts.Load() != 3 {
		t.Errorf("3 %d ", attempts.Load())
	}
}

// TestRetryLogic_AuthErrorNoRetry
func TestRetryLogic_AuthErrorNoRetry(t *testing.T) {
	var attempts atomic.Int32

	authFn := func(ctx context.Context, cred Credential) *AuthResult {
		attempts.Add(1)
		return &AuthResult{
			Success:   false,
			ErrorType: ErrorTypeAuth,
			Error:     errors.New("authentication failed"),
		}
	}

	cred := Credential{Username: "admin", Password: "wrong"}
	config := ConcurrentTestConfig{
		Concurrency: 1,
		MaxRetries:  3,
		RetryDelay:  time.Millisecond,
	}

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	_ = TestCredentialsConcurrently(ctx, []Credential{cred}, authFn, "test", config)

	// 1
	if attempts.Load() != 1 {
		t.Errorf(" %d ", attempts.Load())
	}
}

// mockConn  io.Closer
var _ io.Closer = (*mockConn)(nil)
