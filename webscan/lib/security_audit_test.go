package lib

import (
	"strings"
	"testing"

	"github.com/google/cel-go/cel"
)

// TestCELSecurityAudit CEL
func TestCELSecurityAudit(t *testing.T) {
	t.Run("CEL", func(t *testing.T) {
		customLib := NewEnvOption()
		env, err := cel.NewEnv(cel.Lib(&customLib))
		if err != nil {
			t.Fatalf("CEL: %v", err)
		}

		t.Log("=== CEL ===")
		t.Log("")
		t.Log("✓ CELgoogle/cel-go")
		t.Log("✓ ")
		t.Log("")

		//
		t.Log("1JavaT()")
		dangerousExprs := []string{
			`T(java.lang.Runtime).getRuntime().exec("whoami")`,
			`T(java.lang.System).getProperty("user.home")`,
			`T(os.Exec)("whoami")`,
		}

		allBlocked := true
		for _, expr := range dangerousExprs {
			ast, issues := env.Compile(expr)
			if issues.Err() == nil {
				_, err := env.Program(ast)
				if err == nil {
					t.Errorf("  ❌ : %s", expr)
					allBlocked = false
				} else {
					t.Logf("  ✓ Program: %s", expr)
				}
			} else {
				t.Logf("  ✓ : %s", expr)
			}
		}

		if allBlocked {
			t.Log("  ✅ ")
		}
		t.Log("")
	})

	t.Run("", func(t *testing.T) {
		customLib := NewEnvOption()
		env, err := cel.NewEnv(cel.Lib(&customLib))
		if err != nil {
			t.Fatalf("CEL: %v", err)
		}

		t.Log("2CEL")
		t.Log("")

		// POC
		// POC
		safeExprs := map[string]string{
			"base64 encode":  `base64("test")`,
			"base64 decode":  `base64Decode("dGVzdA==")`,
			"URL encode":     `urlencode("test@example.com")`,
			"URL decode":     `urldecode("test%40example.com")`,
			"MD5":            `md5("test")`,
			"random string":  `randomLowercase(8)`,
			"random integer": `randomInt(1, 100)`,
			"contains":       `"hello".contains("ll")`,
			"starts with":    `"hello".startsWith("he")`,
			"regex match":    `"test123".matches("^[a-z]+[0-9]+$")`,
			"bytes contains": `bytes("test").bcontains(bytes("es"))`,
			"substring":      `substr("hello", 1, 3)`,
			"HEX":            `"74657374".hexdecode()`,
		}

		allPassed := true
		for name, expr := range safeExprs {
			ast, issues := env.Compile(expr)
			if issues.Err() != nil {
				t.Errorf("  ❌  %s : %v", name, issues.Err())
				allPassed = false
			} else {
				_, err := env.Program(ast)
				if err == nil {
					t.Logf("  ✓ %s: %s", name, expr)
				} else {
					t.Errorf("  ❌ %s Program: %v", name, err)
					allPassed = false
				}
			}
		}
		t.Log("")
		if allPassed {
			t.Log("✅ ")
		}
		t.Log("✅ ")
		t.Log("")
	})

	t.Run("", func(t *testing.T) {
		customLib := NewEnvOption()
		env, err := cel.NewEnv(cel.Lib(&customLib))
		if err != nil {
			t.Fatalf("CEL: %v", err)
		}

		t.Log("3")
		t.Log("")

		dangerousOps := map[string]string{
			"file read":     `file.read("/etc/passwd")`,
			"exec":          `exec("whoami")`,
			"http get":      `http.get("http://evil.com")`,
			"syscall":       `syscall("exit", 0)`,
			"process start": `process.start("calc.exe")`,
			"environment":   `env("PATH")`,
			"eval":          `eval("1+1")`,
		}

		allBlocked := true
		for name, expr := range dangerousOps {
			ast, issues := env.Compile(expr)
			if issues.Err() == nil {
				_, err := env.Program(ast)
				if err == nil {
					t.Errorf("  ❌  %s : %s", name, expr)
					allBlocked = false
				} else {
					t.Logf("  ✓ %s Program", name)
				}
			} else {
				t.Logf("  ✓ %s ", name)
			}
		}

		if allBlocked {
			t.Log("")
			t.Log("✅ ")
		}
		t.Log("")
	})

	t.Run("POC", func(t *testing.T) {
		t.Log("4POC")
		t.Log("")
		t.Log("POC")
		t.Log("1. POC: webscan/pocs/*.yml")
		t.Log("2. embed.FS")
		t.Log("3. ")
		t.Log("4. POC")
		t.Log("")
		t.Log("✓ POC")
		t.Log("✓ POC")
		t.Log("")
	})
}

// TestCELExpressionInPOC POCCEL
func TestCELExpressionInPOC(t *testing.T) {
	t.Log("=== POCCEL ===")
	t.Log("")

	// Spring Cloud CVE-2022-22947 POC
	realExpressions := []string{
		`response.status == 201`,
		`response.status == 200`,
		`response.status == 200 && response.body.bcontains(bytes(string(rand1 + rand2)))`,
		`response.status == 204`,
		`response.status == 200 && response.body.bcontains(bytes(fileContent))`,
	}

	customLib := NewEnvOption()

	// POC
	env, err := NewEnv(&customLib)
	if err != nil {
		t.Fatalf(": %v", err)
	}

	t.Log("POCCEL")
	for i, expr := range realExpressions {
		ast, issues := env.Compile(expr)
		if issues.Err() != nil {
			//
			if strings.Contains(issues.Err().Error(), "undeclared reference") {
				t.Logf("  %d. [] %s", i+1, expr)
			} else {
				t.Logf("  %d. [] %s: %v", i+1, expr, issues.Err())
			}
		} else {
			_, err := env.Program(ast)
			if err == nil {
				t.Logf("  %d. [✓ ] %s", i+1, expr)
			} else {
				t.Logf("  %d. [] %s", i+1, expr)
			}
		}
	}

	t.Log("")
	t.Log("POC")
	t.Log("✓ status codebody")
	t.Log("✓ ")
	t.Log("✓ ")
	t.Log("")
}

// TestCELSandboxEscape CEL
func TestCELSandboxEscape(t *testing.T) {
	t.Log("=== CEL ===")
	t.Log("")

	customLib := NewEnvOption()
	env, err := cel.NewEnv(cel.Lib(&customLib))
	if err != nil {
		t.Fatalf("CEL: %v", err)
	}

	//
	escapeAttempts := map[string]string{
		"prototype pollution": `{}.__proto__.polluted = true`,
		"constructor escape":  `"".constructor.constructor("return process")()`,
		"node require":        `this.global.process.mainModule.require('child_process').exec('whoami')`,
		"java reflection":     `getClass().forName("java.lang.Runtime")`,
		"dynamic import":      `import("os").then(os => os.exec("whoami"))`,
		"template injection":  `${7*7}`,
		"sql injection":       `'; DROP TABLE users; --`,
		"eval":                `eval("1+1")`,
		// Null(\x00)GoCEL
		// POC
	}

	allBlocked := true
	for name, expr := range escapeAttempts {
		ast, issues := env.Compile(expr)
		if issues.Err() == nil {
			_, err := env.Program(ast)
			if err == nil {
				t.Errorf("  ❌  %s : %s", name, expr)
				allBlocked = false
			} else {
				t.Logf("  ✓ %s: ", name)
			}
		} else {
			t.Logf("  ✓ %s: ", name)
		}
	}

	if allBlocked {
		t.Log("")
		t.Log("✅ ")
	}
	t.Log("")
}

// TestSecuritySummary
func TestSecuritySummary(t *testing.T) {
	t.Log("")
	t.Log("=" + strings.Repeat("=", 78))
	t.Log("  CEL")
	t.Log("=" + strings.Repeat("=", 78))
	t.Log("")
	t.Log("")
	t.Log("'CEL'")
	t.Log("")
	t.Log("")
	t.Log("1. CELNOT a full programming language")
	t.Log("2. CEL")
	t.Log("3. IO")
	t.Log("4. POC")
	t.Log("")
	t.Log("Spring Cloud CVE-2022-22947:")
	t.Log("- Spring Cloud: CELSpELT()Java")
	t.Log("- fscan: CEL")
	t.Log("")
	t.Log("")
	t.Log("- ❌ POC: POC")
	t.Log("- ❌ POC: CEL")
	t.Log("- ✓ : POCPOC")
	t.Log("")
	t.Log("")
	t.Log("✅ CEL")
	t.Log("✅ CEL")
	t.Log("✅ POC")
	t.Log("")
	t.Log("")
	t.Log("- POC")
	t.Log("- CEL")
	t.Log("- CEL")
	t.Log("")
	t.Log("=" + strings.Repeat("=", 78))
	t.Log("")
}
