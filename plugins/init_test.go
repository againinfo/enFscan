package plugins

import (
	"testing"

	"github.com/shadow1ng/fscan/common"
	"github.com/shadow1ng/fscan/common/config"
)

/*
init_test.go -

GenerateCredentials

  -
  -
  - {user}

""
*/

// =============================================================================
// GenerateCredentials -
// =============================================================================

func TestGenerateCredentials_UserPassPairs_Priority(t *testing.T) {
	/*
	   UserPassPairs


	   - UserPassPairs
	   -  Userdict/Passwords
	   -

	   Bug
	   - UserPassPairs +  →
	   -  UserPassPairs →
	*/

	//
	cfg := common.GetGlobalConfig()
	origUserPassPairs := cfg.Credentials.UserPassPairs
	origUserdict := cfg.Credentials.Userdict
	origPasswords := cfg.Credentials.Passwords
	defer func() {
		cfg.Credentials.UserPassPairs = origUserPassPairs
		cfg.Credentials.Userdict = origUserdict
		cfg.Credentials.Passwords = origPasswords
	}()

	//
	cfg.Credentials.UserPassPairs = []config.CredentialPair{
		{Username: "admin", Password: "Admin@123"},
		{Username: "root", Password: "Root@456"},
	}

	//  Userdict  Passwords
	cfg.Credentials.Userdict = map[string][]string{
		"mysql": {"mysql", "user1", "user2"},
	}
	cfg.Credentials.Passwords = []string{"pass1", "pass2", "pass3"}

	result := GenerateCredentials("mysql", cfg)

	//  2  UserPassPairs
	if len(result) != 2 {
		t.Errorf("Expected 2 credentials from UserPassPairs, got %d", len(result))
	}

	//
	expected := map[string]string{
		"admin": "Admin@123",
		"root":  "Root@456",
	}

	for _, cred := range result {
		if expectedPass, exists := expected[cred.Username]; exists {
			if cred.Password != expectedPass {
				t.Errorf("Username %s: expected password %s, got %s",
					cred.Username, expectedPass, cred.Password)
			}
		} else {
			t.Errorf("Unexpected username: %s", cred.Username)
		}
	}

	t.Logf("✓ UserPassPairs :  %d ", len(result))
}

func TestGenerateCredentials_CartesianProduct(t *testing.T) {
	/*
	    users × passwords


	   -
	   -

	   Bug
	   -
	   -
	   -
	*/

	//
	cfg := common.GetGlobalConfig()
	origUserPassPairs := cfg.Credentials.UserPassPairs
	origUserdict := cfg.Credentials.Userdict
	origPasswords := cfg.Credentials.Passwords
	defer func() {
		cfg.Credentials.UserPassPairs = origUserPassPairs
		cfg.Credentials.Userdict = origUserdict
		cfg.Credentials.Passwords = origPasswords
	}()

	//  UserPassPairs
	cfg.Credentials.UserPassPairs = []config.CredentialPair{}

	cfg.Credentials.Userdict = map[string][]string{
		"ssh": {"root", "admin"},
	}
	cfg.Credentials.Passwords = []string{"123456", "password"}

	result := GenerateCredentials("ssh", cfg)

	//  2 × 2 = 4
	expected := 2 * 2
	if len(result) != expected {
		t.Errorf("Expected %d credentials (2 users × 2 passwords), got %d", expected, len(result))
	}

	//
	expectedCombos := map[string]string{
		"root:123456":    "root",
		"root:password":  "root",
		"admin:123456":   "admin",
		"admin:password": "admin",
	}

	found := make(map[string]bool)
	for _, cred := range result {
		combo := cred.Username + ":" + cred.Password
		found[combo] = true
	}

	for combo := range expectedCombos {
		if !found[combo] {
			t.Errorf("Missing combination: %s", combo)
		}
	}

	t.Logf("✓ : 2 users × 2 passwords = %d ", len(result))
}

func TestGenerateCredentials_PlaceholderReplacement(t *testing.T) {
	/*
	   {user}


	   -  mysql:mysql
	   - {user}

	   Bug
	   - {user}  →  "{user}"
	   -  →
	*/

	//
	cfg := common.GetGlobalConfig()
	origUserPassPairs := cfg.Credentials.UserPassPairs
	origUserdict := cfg.Credentials.Userdict
	origPasswords := cfg.Credentials.Passwords
	defer func() {
		cfg.Credentials.UserPassPairs = origUserPassPairs
		cfg.Credentials.Userdict = origUserdict
		cfg.Credentials.Passwords = origPasswords
	}()

	cfg.Credentials.UserPassPairs = []config.CredentialPair{}

	cfg.Credentials.Userdict = map[string][]string{
		"mysql": {"root", "mysql"},
	}
	cfg.Credentials.Passwords = []string{"{user}", "{user}123"}

	result := GenerateCredentials("mysql", cfg)

	//  2 × 2 = 4
	expected := 2 * 2
	if len(result) != expected {
		t.Errorf("Expected %d credentials, got %d", expected, len(result))
	}

	// {user}
	expectedCombos := map[string]string{
		"root:root":      "root",  // {user} → root
		"root:root123":   "root",  // {user}123 → root123
		"mysql:mysql":    "mysql", // {user} → mysql
		"mysql:mysql123": "mysql", // {user}123 → mysql123
	}

	found := make(map[string]bool)
	for _, cred := range result {
		combo := cred.Username + ":" + cred.Password
		found[combo] = true

		//  "{user}"
		if cred.Password == "{user}" || cred.Password == "{user}123" {
			t.Errorf("Placeholder not replaced: %s:%s", cred.Username, cred.Password)
		}
	}

	for combo := range expectedCombos {
		if !found[combo] {
			t.Errorf("Missing combination: %s", combo)
		}
	}

	t.Logf("✓ {user} :  %d ", len(result))
}

func TestGenerateCredentials_DefaultValues(t *testing.T) {
	/*



	   -
	   -

	   Bug
	   -  →  →
	   -  →
	*/

	//
	cfg := common.GetGlobalConfig()
	origUserPassPairs := cfg.Credentials.UserPassPairs
	origUserdict := cfg.Credentials.Userdict
	origPasswords := cfg.Credentials.Passwords
	defer func() {
		cfg.Credentials.UserPassPairs = origUserPassPairs
		cfg.Credentials.Userdict = origUserdict
		cfg.Credentials.Passwords = origPasswords
	}()

	cfg.Credentials.UserPassPairs = []config.CredentialPair{}
	cfg.Credentials.Userdict = map[string][]string{} //
	cfg.Credentials.Passwords = []string{}           //

	result := GenerateCredentials("unknown_service", cfg)

	//
	// : admin, root, administrator, user, guest, ""6
	// : "", admin, root, password, 1234565
	// 6 × 5 = 30
	expectedUsers := []string{"admin", "root", "administrator", "user", "guest", ""}
	expectedPasswords := []string{"", "admin", "root", "password", "123456"}
	expectedTotal := len(expectedUsers) * len(expectedPasswords)

	if len(result) != expectedTotal {
		t.Errorf("Expected %d credentials with default values, got %d", expectedTotal, len(result))
	}

	//
	usersFound := make(map[string]bool)
	passwordsFound := make(map[string]bool)

	for _, cred := range result {
		usersFound[cred.Username] = true
		passwordsFound[cred.Password] = true
	}

	for _, user := range expectedUsers {
		if !usersFound[user] {
			t.Errorf("Default user not found: %s", user)
		}
	}

	for _, pass := range expectedPasswords {
		if !passwordsFound[pass] {
			t.Errorf("Default password not found: %s", pass)
		}
	}

	t.Logf("✓ : %d users × %d passwords = %d ",
		len(expectedUsers), len(expectedPasswords), len(result))
}

func TestGenerateCredentials_EmptyUserPassPairs(t *testing.T) {
	/*
	    UserPassPairs


	   - UserPassPairs = []  nil
	   -

	   Bug
	   - "" →
	*/

	//
	cfg := common.GetGlobalConfig()
	origUserPassPairs := cfg.Credentials.UserPassPairs
	origUserdict := cfg.Credentials.Userdict
	origPasswords := cfg.Credentials.Passwords
	defer func() {
		cfg.Credentials.UserPassPairs = origUserPassPairs
		cfg.Credentials.Userdict = origUserdict
		cfg.Credentials.Passwords = origPasswords
	}()

	cfg.Credentials.UserPassPairs = []config.CredentialPair{} //
	cfg.Credentials.Userdict = map[string][]string{
		"test": {"user1"},
	}
	cfg.Credentials.Passwords = []string{"pass1"}

	result := GenerateCredentials("test", cfg)

	// 1 × 1 = 1
	if len(result) != 1 {
		t.Errorf("Expected 1 credential (fallback to cartesian), got %d", len(result))
	}

	if result[0].Username != "user1" || result[0].Password != "pass1" {
		t.Errorf("Expected user1:pass1, got %s:%s", result[0].Username, result[0].Password)
	}

	t.Logf("✓  UserPassPairs ")
}
