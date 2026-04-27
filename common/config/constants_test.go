package config

import (
	"strconv"
	"strings"
	"testing"
)

/*
constants_test.go -



  -  →
  -  →
  -  →

"bug
——"
*/

// =============================================================================
//
// =============================================================================

// TestPortGroups_Format
func TestPortGroups_Format(t *testing.T) {
	tests := []struct {
		name      string
		portGroup string
	}{
		{"WebPorts", WebPorts},
		{"MainPorts", MainPorts},
		{"DbPorts", DbPorts},
		{"ServicePorts", ServicePorts},
		{"CommonPorts", CommonPorts},
		{"AllPorts", AllPorts},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			//
			if tt.portGroup == "" {
				t.Error("")
				return
			}

			// AllPorts"1-65535"
			if tt.portGroup == "1-65535" {
				t.Logf("✓ %s ", tt.name)
				return
			}

			//
			ports := strings.Split(tt.portGroup, ",")
			if len(ports) == 0 {
				t.Error("")
				return
			}

			//
			for i, portStr := range ports {
				port, err := strconv.Atoi(strings.TrimSpace(portStr))
				if err != nil {
					t.Errorf("%d '%s' : %v", i+1, portStr, err)
					continue
				}

				//
				if port < 1 || port > 65535 {
					t.Errorf("%d %d  [1-65535]", i+1, port)
				}
			}

			t.Logf("✓ %s %d", tt.name, len(ports))
		})
	}
}

// TestPortGroups_NoEmpty
func TestPortGroups_NoEmpty(t *testing.T) {
	groups := map[string]string{
		"WebPorts":     WebPorts,
		"MainPorts":    MainPorts,
		"DbPorts":      DbPorts,
		"ServicePorts": ServicePorts,
		"CommonPorts":  CommonPorts,
		"AllPorts":     AllPorts,
	}

	for name, ports := range groups {
		if ports == "" {
			t.Errorf("%s ", name)
		}
	}

	t.Logf("✓ ")
}

// TestPortGroups_NoDuplicates
func TestPortGroups_NoDuplicates(t *testing.T) {
	tests := []struct {
		name      string
		portGroup string
	}{
		{"WebPorts", WebPorts},
		{"MainPorts", MainPorts},
		{"DbPorts", DbPorts},
		{"ServicePorts", ServicePorts},
		{"CommonPorts", CommonPorts},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if tt.portGroup == "1-65535" {
				t.Skip("")
				return
			}

			ports := strings.Split(tt.portGroup, ",")
			seen := make(map[string]bool)
			duplicates := []string{}

			for _, port := range ports {
				port = strings.TrimSpace(port)
				if seen[port] {
					duplicates = append(duplicates, port)
				}
				seen[port] = true
			}

			if len(duplicates) > 0 {
				t.Errorf("%s : %v", tt.name, duplicates)
			} else {
				t.Logf("✓ %s ", tt.name)
			}
		})
	}
}

// TestGetPortGroups_Completeness GetPortGroups
//
// map
func TestGetPortGroups_Completeness(t *testing.T) {
	groups := GetPortGroups()

	expectedKeys := []string{"web", "main", "db", "service", "common", "all"}
	for _, key := range expectedKeys {
		if _, ok := groups[key]; !ok {
			t.Errorf("GetPortGroups: %s", key)
		}
	}

	if len(groups) != len(expectedKeys) {
		t.Errorf("GetPortGroups%d%d", len(groups), len(expectedKeys))
	}

	t.Logf("✓ GetPortGroups%d", len(expectedKeys))
}

// TestGetPortGroups_Values GetPortGroups
func TestGetPortGroups_Values(t *testing.T) {
	groups := GetPortGroups()

	tests := []struct {
		key      string
		expected string
	}{
		{"web", WebPorts},
		{"main", MainPorts},
		{"db", DbPorts},
		{"service", ServicePorts},
		{"common", CommonPorts},
		{"all", AllPorts},
	}

	for _, tt := range tests {
		t.Run(tt.key, func(t *testing.T) {
			actual, ok := groups[tt.key]
			if !ok {
				t.Fatalf("GetPortGroups: %s", tt.key)
			}

			if actual != tt.expected {
				t.Errorf("GetPortGroups[%s] \n20: %s...\n20: %s...",
					tt.key, tt.expected[:20], actual[:20])
			}

			t.Logf("✓ %s ", tt.key)
		})
	}
}

// =============================================================================
//
// =============================================================================

// TestDefaultProbeMap_NoEmpty
func TestDefaultProbeMap_NoEmpty(t *testing.T) {
	if len(DefaultProbeMap) == 0 {
		t.Error("DefaultProbeMap")
		return
	}

	//
	for i, probe := range DefaultProbeMap {
		if probe == "" {
			t.Errorf("%d", i+1)
		}
	}

	t.Logf("✓ DefaultProbeMap%d", len(DefaultProbeMap))
}

// TestDefaultPortMap_ValidKeys DefaultPortMap
func TestDefaultPortMap_ValidKeys(t *testing.T) {
	invalidPorts := []int{}

	for port := range DefaultPortMap {
		if port < 1 || port > 65535 {
			invalidPorts = append(invalidPorts, port)
		}
	}

	if len(invalidPorts) > 0 {
		t.Errorf("DefaultPortMap: %v", invalidPorts)
	} else {
		t.Logf("✓ DefaultPortMap%d", len(DefaultPortMap))
	}
}

// TestDefaultPortMap_NoEmptyValues DefaultPortMap
func TestDefaultPortMap_NoEmptyValues(t *testing.T) {
	emptyPorts := []int{}

	for port, probes := range DefaultPortMap {
		if len(probes) == 0 {
			emptyPorts = append(emptyPorts, port)
		}
	}

	if len(emptyPorts) > 0 {
		t.Errorf(": %v", emptyPorts)
	} else {
		t.Logf("✓ DefaultPortMap")
	}
}

// =============================================================================
//
// =============================================================================

// TestDefaultUserDict_NoEmptyKeys DefaultUserDict
func TestDefaultUserDict_NoEmptyKeys(t *testing.T) {
	for service, users := range DefaultUserDict {
		if service == "" {
			t.Error("DefaultUserDict")
		}

		if len(users) == 0 {
			t.Errorf(" '%s' ", service)
		}
	}

	t.Logf("✓ DefaultUserDict%d", len(DefaultUserDict))
}

// TestDefaultUserDict_CommonServices DefaultUserDict
func TestDefaultUserDict_CommonServices(t *testing.T) {
	commonServices := []string{"ftp", "mysql", "mssql", "ssh", "redis", "mongodb"}

	for _, service := range commonServices {
		if _, ok := DefaultUserDict[service]; !ok {
			t.Errorf("DefaultUserDict: %s", service)
		}
	}

	t.Logf("✓ DefaultUserDict")
}

// TestDefaultUserDict_AllowsEmptyUser DefaultUserDict
//
// redis
func TestDefaultUserDict_AllowsEmptyUser(t *testing.T) {
	// redis
	redisUsers, ok := DefaultUserDict["redis"]
	if !ok {
		t.Skip("DefaultUserDictredis")
		return
	}

	hasEmptyUser := false
	for _, user := range redisUsers {
		if user == "" {
			hasEmptyUser = true
			break
		}
	}

	if !hasEmptyUser {
		t.Error("redis")
	} else {
		t.Logf("✓ redis")
	}
}

// TestDefaultPasswords_NoEmpty DefaultPasswords
func TestDefaultPasswords_NoEmpty(t *testing.T) {
	if len(DefaultPasswords) == 0 {
		t.Error("DefaultPasswords")
		return
	}

	t.Logf("✓ DefaultPasswords%d", len(DefaultPasswords))
}

// TestDefaultPasswords_AllowsEmptyPassword DefaultPasswords
func TestDefaultPasswords_AllowsEmptyPassword(t *testing.T) {
	//
	hasEmptyPassword := false
	for _, pass := range DefaultPasswords {
		if pass == "" {
			hasEmptyPassword = true
			break
		}
	}

	if !hasEmptyPassword {
		t.Error("DefaultPasswords")
	} else {
		t.Logf("✓ DefaultPasswords")
	}
}

// TestDefaultPasswords_HasPlaceholder DefaultPasswords
func TestDefaultPasswords_HasPlaceholder(t *testing.T) {
	// {user}=
	hasPlaceholder := false
	for _, pass := range DefaultPasswords {
		if strings.Contains(pass, "{user}") {
			hasPlaceholder = true
			break
		}
	}

	if !hasPlaceholder {
		t.Error("DefaultPasswords{user}=")
	} else {
		t.Logf("✓ DefaultPasswords{user}")
	}
}

// =============================================================================
//
// =============================================================================

// TestPocInfo_Fields PocInfo
func TestPocInfo_Fields(t *testing.T) {
	poc := PocInfo{
		Target:  "http://example.com",
		PocName: "test-poc",
	}

	if poc.Target != "http://example.com" {
		t.Error("PocInfo.Target")
	}

	if poc.PocName != "test-poc" {
		t.Error("PocInfo.PocName")
	}

	t.Logf("✓ PocInfo")
}

// TestCredentialPair_Fields CredentialPair
func TestCredentialPair_Fields(t *testing.T) {
	cred := CredentialPair{
		Username: "admin",
		Password: "password123",
	}

	if cred.Username != "admin" {
		t.Error("CredentialPair.Username")
	}

	if cred.Password != "password123" {
		t.Error("CredentialPair.Password")
	}

	t.Logf("✓ CredentialPair")
}
