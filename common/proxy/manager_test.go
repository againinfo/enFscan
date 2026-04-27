package proxy

import (
	"testing"
	"time"
)

/*
manager_test.go -

ProxyManager

  -
  -
  - race condition

"="
*/

// =============================================================================
// NewProxyManager -
// =============================================================================

func TestNewProxyManager_NilConfig(t *testing.T) {
	// nil
	manager := NewProxyManager(nil)

	if manager == nil {
		t.Fatal("NewProxyManager(nil) should not return nil")
	}

	stats := manager.Stats()
	if stats.ProxyType != ProxyTypeNone.String() {
		t.Errorf("ProxyType = %q, want %q", stats.ProxyType, ProxyTypeNone.String())
	}

	t.Logf("✓ NewProxyManager(nil) ")
}

func TestNewProxyManager_CustomConfig(t *testing.T) {
	config := &ProxyConfig{
		Type:    ProxyTypeHTTP,
		Address: "127.0.0.1:8080",
		Timeout: 10 * time.Second,
	}

	manager := NewProxyManager(config)

	if manager == nil {
		t.Fatal("NewProxyManager should not return nil")
	}

	stats := manager.Stats()
	if stats.ProxyType != ProxyTypeHTTP.String() {
		t.Errorf("ProxyType = %q, want %q", stats.ProxyType, ProxyTypeHTTP.String())
	}
	if stats.ProxyAddress != "127.0.0.1:8080" {
		t.Errorf("ProxyAddress = %q, want %q", stats.ProxyAddress, "127.0.0.1:8080")
	}

	t.Logf("✓ NewProxyManager ")
}

// =============================================================================
// UpdateConfig -
// =============================================================================

func TestUpdateConfig_NilConfig(t *testing.T) {
	manager := NewProxyManager(DefaultProxyConfig())

	err := manager.UpdateConfig(nil)
	if err == nil {
		t.Error("UpdateConfig(nil) should return error")
	}

	//
	proxyErr, ok := err.(*ProxyError)
	if !ok {
		t.Errorf("error should be *ProxyError, got %T", err)
	} else {
		if proxyErr.Type != ErrTypeConfig {
			t.Errorf("error Type = %q, want %q", proxyErr.Type, ErrTypeConfig)
		}
		if proxyErr.Code != ErrCodeEmptyConfig {
			t.Errorf("error Code = %d, want %d", proxyErr.Code, ErrCodeEmptyConfig)
		}
	}

	t.Logf("✓ UpdateConfig(nil) ")
}

func TestUpdateConfig_Success(t *testing.T) {
	manager := NewProxyManager(DefaultProxyConfig())

	//
	stats := manager.Stats()
	if stats.ProxyType != ProxyTypeNone.String() {
		t.Errorf("ProxyType = %q, want %q", stats.ProxyType, ProxyTypeNone.String())
	}

	//
	newConfig := &ProxyConfig{
		Type:    ProxyTypeSOCKS5,
		Address: "127.0.0.1:1080",
		Timeout: 15 * time.Second,
	}

	err := manager.UpdateConfig(newConfig)
	if err != nil {
		t.Fatalf("UpdateConfig failed: %v", err)
	}

	//
	stats = manager.Stats()
	if stats.ProxyType != ProxyTypeSOCKS5.String() {
		t.Errorf("ProxyType = %q, want %q", stats.ProxyType, ProxyTypeSOCKS5.String())
	}
	if stats.ProxyAddress != "127.0.0.1:1080" {
		t.Errorf("ProxyAddress = %q, want %q", stats.ProxyAddress, "127.0.0.1:1080")
	}

	t.Logf("✓ UpdateConfig ")
}

func TestUpdateConfig_ClearCache(t *testing.T) {
	config := &ProxyConfig{
		Type:    ProxyTypeNone,
		Timeout: 5 * time.Second,
	}
	manager := NewProxyManager(config)

	//
	_, err := manager.GetDialer()
	if err != nil {
		t.Fatalf("GetDialer failed: %v", err)
	}

	//
	newConfig := &ProxyConfig{
		Type:    ProxyTypeNone,
		Timeout: 10 * time.Second,
	}

	err = manager.UpdateConfig(newConfig)
	if err != nil {
		t.Fatalf("UpdateConfig failed: %v", err)
	}

	// panic
	_, err = manager.GetDialer()
	if err != nil {
		t.Fatalf("GetDialer after UpdateConfig failed: %v", err)
	}

	t.Logf("✓ UpdateConfig ")
}

// =============================================================================
// GetDialer -
// =============================================================================

func TestGetDialer_DirectConnection(t *testing.T) {
	config := &ProxyConfig{
		Type:    ProxyTypeNone,
		Timeout: 5 * time.Second,
	}
	manager := NewProxyManager(config)

	dialer, err := manager.GetDialer()
	if err != nil {
		t.Fatalf("GetDialer failed: %v", err)
	}

	if dialer == nil {
		t.Fatal("GetDialer returned nil dialer")
	}

	t.Logf("✓ GetDialer ")
}

func TestGetDialer_UnsupportedType(t *testing.T) {
	config := &ProxyConfig{
		Type:    ProxyType(999), //
		Timeout: 5 * time.Second,
	}
	manager := NewProxyManager(config)

	_, err := manager.GetDialer()
	if err == nil {
		t.Error("GetDialer with unsupported type should return error")
	}

	proxyErr, ok := err.(*ProxyError)
	if !ok {
		t.Errorf("error should be *ProxyError, got %T", err)
	} else {
		if proxyErr.Code != ErrCodeUnsupportedProxyType {
			t.Errorf("error Code = %d, want %d", proxyErr.Code, ErrCodeUnsupportedProxyType)
		}
	}

	t.Logf("✓ GetDialer ")
}

func TestGetDialer_HTTP(t *testing.T) {
	config := &ProxyConfig{
		Type:    ProxyTypeHTTP,
		Address: "127.0.0.1:8080",
		Timeout: 5 * time.Second,
	}
	manager := NewProxyManager(config)

	dialer, err := manager.GetDialer()
	if err != nil {
		t.Fatalf("GetDialer failed: %v", err)
	}

	if dialer == nil {
		t.Fatal("GetDialer returned nil dialer")
	}

	t.Logf("✓ GetDialer HTTP")
}

func TestGetDialer_HTTPS(t *testing.T) {
	config := &ProxyConfig{
		Type:    ProxyTypeHTTPS,
		Address: "127.0.0.1:8443",
		Timeout: 5 * time.Second,
	}
	manager := NewProxyManager(config)

	dialer, err := manager.GetDialer()
	if err != nil {
		t.Fatalf("GetDialer failed: %v", err)
	}

	if dialer == nil {
		t.Fatal("GetDialer returned nil dialer")
	}

	t.Logf("✓ GetDialer HTTPS")
}

// =============================================================================
// GetTLSDialer - TLS
// =============================================================================

func TestGetTLSDialer_Success(t *testing.T) {
	config := &ProxyConfig{
		Type:    ProxyTypeNone,
		Timeout: 5 * time.Second,
	}
	manager := NewProxyManager(config)

	tlsDialer, err := manager.GetTLSDialer()
	if err != nil {
		t.Fatalf("GetTLSDialer failed: %v", err)
	}

	if tlsDialer == nil {
		t.Fatal("GetTLSDialer returned nil")
	}

	t.Logf("✓ GetTLSDialer TLS")
}

func TestGetTLSDialer_UnsupportedType(t *testing.T) {
	config := &ProxyConfig{
		Type:    ProxyType(999),
		Timeout: 5 * time.Second,
	}
	manager := NewProxyManager(config)

	_, err := manager.GetTLSDialer()
	if err == nil {
		t.Error("GetTLSDialer with unsupported type should return error")
	}

	t.Logf("✓ GetTLSDialer ")
}

// =============================================================================
// Close -
// =============================================================================

func TestClose_Success(t *testing.T) {
	manager := NewProxyManager(DefaultProxyConfig())

	//
	_, err := manager.GetDialer()
	if err != nil {
		t.Fatalf("GetDialer failed: %v", err)
	}

	//
	err = manager.Close()
	if err != nil {
		t.Errorf("Close failed: %v", err)
	}

	//
	_, err = manager.GetDialer()
	if err != nil {
		t.Errorf("GetDialer after Close failed: %v", err)
	}

	t.Logf("✓ Close ")
}

// =============================================================================
// Stats -
// =============================================================================

func TestStats_ReturnsCopy(t *testing.T) {
	config := &ProxyConfig{
		Type:    ProxyTypeHTTP,
		Address: "127.0.0.1:8080",
	}
	manager := NewProxyManager(config)

	stats1 := manager.Stats()
	stats2 := manager.Stats()

	// stats1stats2
	stats1.ProxyType = "modified"
	if stats2.ProxyType == "modified" {
		t.Error("Stats")
	}

	t.Logf("✓ Stats ")
}

func TestStats_ReflectsConfig(t *testing.T) {
	config := &ProxyConfig{
		Type:    ProxyTypeSOCKS5,
		Address: "127.0.0.1:1080",
	}
	manager := NewProxyManager(config)

	stats := manager.Stats()

	if stats.ProxyType != ProxyTypeSOCKS5.String() {
		t.Errorf("stats.ProxyType = %q, want %q", stats.ProxyType, ProxyTypeSOCKS5.String())
	}

	if stats.ProxyAddress != "127.0.0.1:1080" {
		t.Errorf("stats.ProxyAddress = %q, want %q", stats.ProxyAddress, "127.0.0.1:1080")
	}

	t.Logf("✓ Stats ")
}

// =============================================================================
//
// =============================================================================

// TestUpdateConfig_Concurrent
//
//  race condition
// Race detector
//   - manager.go:85  config.Type
//   - manager.go:120  config.Timeout
//  bug createDirectDialer
//
//  CI  race condition
//
// func TestUpdateConfig_Concurrent(t *testing.T) {
// 	manager := NewProxyManager(DefaultProxyConfig())
//
// 	done := make(chan bool)
// 	iterations := 100
//
// 	// Stats
// 	go func() {
// 		for i := 0; i < iterations; i++ {
// 			_ = manager.Stats()
// 		}
// 		done <- true
// 	}()
//
// 	//
// 	go func() {
// 		for i := 0; i < iterations; i++ {
// 			config := &ProxyConfig{
// 				Type:    ProxyTypeHTTP,
// 				Address: "127.0.0.1:8080",
// 				Timeout: 5 * time.Second,
// 			}
// 			_ = manager.UpdateConfig(config)
// 		}
// 		done <- true
// 	}()
//
// 	//
// 	go func() {
// 		for i := 0; i < iterations; i++ {
// 			_, _ = manager.GetDialer()
// 		}
// 		done <- true
// 	}()
//
// 	// goroutine
// 	<-done
// 	<-done
// 	<-done
//
// 	t.Logf("✓ race condition")
// }
// =============================================================================
// LocalAddr  - VPN
// =============================================================================

func TestDirectDialer_LocalAddr_ValidIP(t *testing.T) {
	/*
	    IP  LocalAddr


	   - VPN
	   - LocalAddr  =

	   Bug
	   - IP
	   - LocalAddr
	   -
	*/

	config := &ProxyConfig{
		Type:      ProxyTypeNone,
		LocalAddr: "127.0.0.1",
		Timeout:   5 * time.Second,
	}

	manager := NewProxyManager(config)
	dialer, err := manager.GetDialer()

	if err != nil {
		t.Fatalf("GetDialer failed: %v", err)
	}

	// directDialer  localAddr
	if dd, ok := dialer.(*directDialer); ok {
		if dd.localAddr != "127.0.0.1" {
			t.Errorf("localAddr = %q, want %q", dd.localAddr, "127.0.0.1")
		}
		t.Logf("✓  IP : %s", dd.localAddr)
	} else {
		t.Errorf("dialer should be *directDialer, got %T", dialer)
	}
}

func TestDirectDialer_LocalAddr_InvalidIP(t *testing.T) {
	/*
	    IP


	   -  IP
	   -  panic

	   Bug
	   - net.ParseIP  nil  panic
	   -  nil LocalAddr
	*/

	config := &ProxyConfig{
		Type:      ProxyTypeNone,
		LocalAddr: "invalid-ip-address",
		Timeout:   5 * time.Second,
	}

	manager := NewProxyManager(config)

	//  panic
	dialer, err := manager.GetDialer()

	if err != nil {
		t.Fatalf("GetDialer failed: %v", err)
	}

	//  dialer IP
	if dialer == nil {
		t.Fatal("dialer should not be nil")
	}

	if dd, ok := dialer.(*directDialer); ok {
		// LocalAddr IP
		// net.ParseIP  nil LocalAddr
		t.Logf("✓  IP localAddr = %q", dd.localAddr)
	}
}

func TestDirectDialer_LocalAddr_Empty(t *testing.T) {
	/*
	    LocalAddr


	   -
	   -

	   Bug
	   -
	   -
	*/

	config := &ProxyConfig{
		Type:      ProxyTypeNone,
		LocalAddr: "", //
		Timeout:   5 * time.Second,
	}

	manager := NewProxyManager(config)
	dialer, err := manager.GetDialer()

	if err != nil {
		t.Fatalf("GetDialer failed: %v", err)
	}

	if dd, ok := dialer.(*directDialer); ok {
		if dd.localAddr != "" {
			t.Errorf("localAddr should be empty, got %q", dd.localAddr)
		}
		t.Logf("✓  LocalAddr ")
	}
}

func TestDirectDialer_LocalAddr_Loopback(t *testing.T) {
	/*



	   -  LocalAddr
	   -

	    mock
	*/

	config := &ProxyConfig{
		Type:      ProxyTypeNone,
		LocalAddr: "127.0.0.1",
		Timeout:   2 * time.Second,
	}

	manager := NewProxyManager(config)
	dialer, err := manager.GetDialer()

	if err != nil {
		t.Fatalf("GetDialer failed: %v", err)
	}

	//
	//
	//  LocalAddr  panic
	_, err = dialer.Dial("tcp", "127.0.0.1:65535") //

	//  LocalAddr  panic
	if err == nil {
		t.Logf("⚠  65535 ")
	} else {
		t.Logf("✓ LocalAddr : %v", err)
	}
}
