package proxy

import (
	"errors"
	"testing"
)

/*
types_test.go -

ProxyTypeProxyConfigProxyError

  -
  -
  -

"
"
*/

// =============================================================================
// ProxyType -
// =============================================================================

// TestProxyType_String ProxyType.String()
func TestProxyType_String(t *testing.T) {
	tests := []struct {
		name      string
		proxyType ProxyType
		expected  string
	}{
		{"None", ProxyTypeNone, "none"},
		{"HTTP", ProxyTypeHTTP, "http"},
		{"HTTPS", ProxyTypeHTTPS, "https"},
		{"SOCKS5", ProxyTypeSOCKS5, "socks5"},
		{"Unknown", ProxyType(999), "unknown"},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			result := tt.proxyType.String()
			if result != tt.expected {
				t.Errorf("ProxyType(%d).String() = %q, want %q",
					tt.proxyType, result, tt.expected)
			}

			t.Logf("✓ ProxyType(%d) → %q", tt.proxyType, result)
		})
	}
}

// TestProxyType_AllEnums
func TestProxyType_AllEnums(t *testing.T) {
	// 0
	tests := []struct {
		name     string
		value    ProxyType
		expected int
	}{
		{"ProxyTypeNone", ProxyTypeNone, 0},
		{"ProxyTypeHTTP", ProxyTypeHTTP, 1},
		{"ProxyTypeHTTPS", ProxyTypeHTTPS, 2},
		{"ProxyTypeSOCKS5", ProxyTypeSOCKS5, 3},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if int(tt.value) != tt.expected {
				t.Errorf("%s = %d, want %d", tt.name, tt.value, tt.expected)
			}
		})
	}

	t.Logf("✓ ProxyType")
}

// =============================================================================
// ProxyConfig -
// =============================================================================

// TestDefaultProxyConfig_Values DefaultProxyConfig
func TestDefaultProxyConfig_Values(t *testing.T) {
	config := DefaultProxyConfig()

	if config == nil {
		t.Fatal("DefaultProxyConfig() nil")
	}

	//
	if config.Type != ProxyTypeNone {
		t.Errorf("Type = %v, want %v", config.Type, ProxyTypeNone)
	}

	//
	if config.Timeout != DefaultProxyTimeout {
		t.Errorf("Timeout = %v, want %v", config.Timeout, DefaultProxyTimeout)
	}

	//
	if config.MaxRetries != DefaultProxyMaxRetries {
		t.Errorf("MaxRetries = %d, want %d", config.MaxRetries, DefaultProxyMaxRetries)
	}

	// KeepAlive
	if config.KeepAlive != DefaultProxyKeepAlive {
		t.Errorf("KeepAlive = %v, want %v", config.KeepAlive, DefaultProxyKeepAlive)
	}

	// IdleTimeout
	if config.IdleTimeout != DefaultProxyIdleTimeout {
		t.Errorf("IdleTimeout = %v, want %v", config.IdleTimeout, DefaultProxyIdleTimeout)
	}

	// MaxIdleConns
	if config.MaxIdleConns != DefaultProxyMaxIdleConns {
		t.Errorf("MaxIdleConns = %d, want %d", config.MaxIdleConns, DefaultProxyMaxIdleConns)
	}

	t.Logf("✓ ")
}

// TestDefaultProxyConfig_Reasonable
func TestDefaultProxyConfig_Reasonable(t *testing.T) {
	config := DefaultProxyConfig()

	//  > 0
	if config.Timeout <= 0 {
		t.Error("Timeout0")
	}

	//  >= 0
	if config.MaxRetries < 0 {
		t.Error("MaxRetries >= 0")
	}

	// KeepAlive > 0
	if config.KeepAlive <= 0 {
		t.Error("KeepAlive0")
	}

	// IdleTimeout > 0
	if config.IdleTimeout <= 0 {
		t.Error("IdleTimeout0")
	}

	// MaxIdleConns > 0
	if config.MaxIdleConns <= 0 {
		t.Error("MaxIdleConns0")
	}

	// IdleTimeout > Timeout
	if config.IdleTimeout < config.Timeout {
		t.Error("IdleTimeoutTimeout")
	}

	t.Logf("✓ ")
}

// TestProxyConfig_CustomValues ProxyConfig
func TestProxyConfig_CustomValues(t *testing.T) {
	config := &ProxyConfig{
		Type:     ProxyTypeHTTP,
		Address:  "127.0.0.1:8080",
		Username: "user",
		Password: "pass",
	}

	//
	_ = config.Type
	_ = config.Address
	_ = config.Username
	_ = config.Password

	if config.Type != ProxyTypeHTTP {
		t.Error("Type")
	}

	if config.Address != "127.0.0.1:8080" {
		t.Error("Address")
	}

	if config.Username != "user" {
		t.Error("Username")
	}

	if config.Password != "pass" {
		t.Error("Password")
	}

	t.Logf("✓ ProxyConfig")
}

// =============================================================================
// ProxyError -
// =============================================================================

// TestProxyError_Error ProxyError.Error()
func TestProxyError_Error(t *testing.T) {
	t.Run("Cause", func(t *testing.T) {
		err := &ProxyError{
			Type:    "test_error",
			Message: "test message",
			Code:    100,
		}

		expected := "test message"
		if err.Error() != expected {
			t.Errorf("Error() = %q, want %q", err.Error(), expected)
		}

		t.Logf("✓ ProxyErrorCauseMessage")
	})

	t.Run("Cause", func(t *testing.T) {
		cause := errors.New("root cause")
		err := &ProxyError{
			Type:    "test_error",
			Message: "test message",
			Code:    100,
			Cause:   cause,
		}

		expected := "test message: root cause"
		if err.Error() != expected {
			t.Errorf("Error() = %q, want %q", err.Error(), expected)
		}

		t.Logf("✓ ProxyErrorCause")
	})
}

// TestNewProxyError NewProxyError
func TestNewProxyError(t *testing.T) {
	t.Run("Cause", func(t *testing.T) {
		err := NewProxyError("config_error", "invalid config", 1001, nil)

		if err.Type != "config_error" {
			t.Errorf("Type = %q, want %q", err.Type, "config_error")
		}

		if err.Message != "invalid config" {
			t.Errorf("Message = %q, want %q", err.Message, "invalid config")
		}

		if err.Code != 1001 {
			t.Errorf("Code = %d, want %d", err.Code, 1001)
		}

		if err.Cause != nil {
			t.Error("Causenil")
		}

		t.Logf("✓ NewProxyErrorCause")
	})

	t.Run("Cause", func(t *testing.T) {
		cause := errors.New("connection refused")
		err := NewProxyError("connection_error", "failed to connect", 2001, cause)

		if err.Type != "connection_error" {
			t.Errorf("Type = %q, want %q", err.Type, "connection_error")
		}

		if err.Message != "failed to connect" {
			t.Errorf("Message = %q, want %q", err.Message, "failed to connect")
		}

		if err.Code != 2001 {
			t.Errorf("Code = %d, want %d", err.Code, 2001)
		}

		if !errors.Is(err.Cause, cause) {
			t.Error("Causecause")
		}

		t.Logf("✓ NewProxyErrorCause")
	})
}

// TestProxyError_AllErrorTypes
func TestProxyError_AllErrorTypes(t *testing.T) {
	errorTypes := []struct {
		name     string
		constant string
	}{
		{"Config", ErrTypeConfig},
		{"Connection", ErrTypeConnection},
		{"Auth", ErrTypeAuth},
		{"Timeout", ErrTypeTimeout},
		{"Protocol", ErrTypeProtocol},
	}

	for _, et := range errorTypes {
		t.Run(et.name, func(t *testing.T) {
			if et.constant == "" {
				t.Errorf("%s", et.name)
			}

			//
			err := NewProxyError(et.constant, et.name+" error", 0, nil)
			if err.Type != et.constant {
				t.Errorf("Type = %q, want %q", err.Type, et.constant)
			}

			t.Logf("✓ %s: %q", et.name, et.constant)
		})
	}
}

// =============================================================================
//
// =============================================================================

// TestProxyConstants_Reasonable
func TestProxyConstants_Reasonable(t *testing.T) {
	// 0
	if DefaultProxyTimeout <= 0 {
		t.Error("DefaultProxyTimeout0")
	}

	//  >= 0
	if DefaultProxyMaxRetries < 0 {
		t.Error("DefaultProxyMaxRetries >= 0")
	}

	// KeepAlive0
	if DefaultProxyKeepAlive <= 0 {
		t.Error("DefaultProxyKeepAlive0")
	}

	// IdleTimeout0
	if DefaultProxyIdleTimeout <= 0 {
		t.Error("DefaultProxyIdleTimeout0")
	}

	// MaxIdleConns0
	if DefaultProxyMaxIdleConns <= 0 {
		t.Error("DefaultProxyMaxIdleConns0")
	}

	t.Logf("✓ ")
}

// TestProxyTypeStrings_NoEmpty
func TestProxyTypeStrings_NoEmpty(t *testing.T) {
	typeStrings := []struct {
		name  string
		value string
	}{
		{"ProxyTypeStringNone", ProxyTypeStringNone},
		{"ProxyTypeStringHTTP", ProxyTypeStringHTTP},
		{"ProxyTypeStringHTTPS", ProxyTypeStringHTTPS},
		{"ProxyTypeStringSOCKS5", ProxyTypeStringSOCKS5},
		{"ProxyTypeStringUnknown", ProxyTypeStringUnknown},
	}

	for _, ts := range typeStrings {
		t.Run(ts.name, func(t *testing.T) {
			if ts.value == "" {
				t.Errorf("%s", ts.name)
			}

			t.Logf("✓ %s = %q", ts.name, ts.value)
		})
	}
}
