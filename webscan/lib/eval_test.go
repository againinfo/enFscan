package lib

import (
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
	"testing"

	"github.com/google/cel-go/common/types"
)

// =============================================================================
// eval_encoding.go  -
// =============================================================================

func TestBase64Encoding(t *testing.T) {
	tests := []struct {
		name     string
		input    string
		expected string
	}{
		{"ascii text", "hello", "aGVsbG8="},
		{"symbols", "test@123", "dGVzdEAxMjM="},
		{"sample text", "sample", "c2FtcGxl"},
		{"empty string", "", ""},
	}

	customLib := NewEnvOption()
	env, err := NewEnv(&customLib)
	if err != nil {
		t.Fatalf(" CEL : %v", err)
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			expr := `base64("` + tt.input + `")`
			result, err := Evaluate(env, expr, map[string]interface{}{})
			if err != nil {
				t.Fatalf(": %v", err)
			}

			str, ok := result.(types.String)
			if !ok {
				t.Fatalf(" String %T", result)
			}

			if string(str) != tt.expected {
				t.Errorf("base64() = %q, want %q", str, tt.expected)
			}
		})
	}
}

func TestBase64Decoding(t *testing.T) {
	tests := []struct {
		name     string
		input    string
		expected string
	}{
		{"", "aGVsbG8=", "hello"},
		{"", "dGVzdEAxMjM=", "test@123"},
		{"", "", ""},
	}

	customLib := NewEnvOption()
	env, err := NewEnv(&customLib)
	if err != nil {
		t.Fatalf(" CEL : %v", err)
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			expr := `base64Decode("` + tt.input + `")`
			result, err := Evaluate(env, expr, map[string]interface{}{})
			if err != nil {
				t.Fatalf(": %v", err)
			}

			str, ok := result.(types.String)
			if !ok {
				t.Fatalf(" String %T", result)
			}

			if string(str) != tt.expected {
				t.Errorf("base64Decode() = %q, want %q", str, tt.expected)
			}
		})
	}
}

func TestURLEncoding(t *testing.T) {
	tests := []struct {
		name     string
		input    string
		expected string
	}{
		{"", "hello world", "hello+world"},
		{"", "test@example.com", "test%40example.com"},
		{"", "/api/v1/users", "%2Fapi%2Fv1%2Fusers"},
		{"", "", ""},
	}

	customLib := NewEnvOption()
	env, err := NewEnv(&customLib)
	if err != nil {
		t.Fatalf(" CEL : %v", err)
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			expr := `urlencode("` + tt.input + `")`
			result, err := Evaluate(env, expr, map[string]interface{}{})
			if err != nil {
				t.Fatalf(": %v", err)
			}

			str, ok := result.(types.String)
			if !ok {
				t.Fatalf(" String %T", result)
			}

			if string(str) != tt.expected {
				t.Errorf("urlencode() = %q, want %q", str, tt.expected)
			}
		})
	}
}

func TestURLDecoding(t *testing.T) {
	tests := []struct {
		name     string
		input    string
		expected string
	}{
		{"", "hello+world", "hello world"},
		{"", "test%40example.com", "test@example.com"},
		{"", "%2Fapi%2Fv1%2Fusers", "/api/v1/users"},
		{"", "", ""},
	}

	customLib := NewEnvOption()
	env, err := NewEnv(&customLib)
	if err != nil {
		t.Fatalf(" CEL : %v", err)
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			expr := `urldecode("` + tt.input + `")`
			result, err := Evaluate(env, expr, map[string]interface{}{})
			if err != nil {
				t.Fatalf(": %v", err)
			}

			str, ok := result.(types.String)
			if !ok {
				t.Fatalf(" String %T", result)
			}

			if string(str) != tt.expected {
				t.Errorf("urldecode() = %q, want %q", str, tt.expected)
			}
		})
	}
}

// =============================================================================
// eval_crypto.go  -
// =============================================================================

func TestMD5Function(t *testing.T) {
	tests := []struct {
		name     string
		input    string
		expected string
	}{
		{"", "hello", "5d41402abc4b2a76b9719d911017c592"},
		{"", "123456", "e10adc3949ba59abbe56e057f20f883e"},
		{"", "", "d41d8cd98f00b204e9800998ecf8427e"},
		{"", "admin@123", "e6e061838856bf47e1de730719fb2609"},
	}

	customLib := NewEnvOption()
	env, err := NewEnv(&customLib)
	if err != nil {
		t.Fatalf(" CEL : %v", err)
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			expr := `md5("` + tt.input + `")`
			result, err := Evaluate(env, expr, map[string]interface{}{})
			if err != nil {
				t.Fatalf(": %v", err)
			}

			str, ok := result.(types.String)
			if !ok {
				t.Fatalf(" String %T", result)
			}

			if string(str) != tt.expected {
				t.Errorf("md5() = %q, want %q", str, tt.expected)
			}
		})
	}
}

// =============================================================================
// eval_random.go  -
// =============================================================================

func TestRandomInt(t *testing.T) {
	customLib := NewEnvOption()
	env, err := NewEnv(&customLib)
	if err != nil {
		t.Fatalf(" CEL : %v", err)
	}

	tests := []struct {
		name string
		expr string
		min  int64
		max  int64
	}{
		{"1-10", "randomInt(1, 10)", 1, 10},
		{"100-200", "randomInt(100, 200)", 100, 200},
		{"0-1", "randomInt(0, 1)", 0, 1},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			for i := 0; i < 10; i++ { // 10
				result, err := Evaluate(env, tt.expr, map[string]interface{}{})
				if err != nil {
					t.Fatalf(": %v", err)
				}

				num, ok := result.(types.Int)
				if !ok {
					t.Fatalf(" Int %T", result)
				}

				if int64(num) < tt.min || int64(num) >= tt.max {
					t.Errorf("randomInt() = %d,  [%d, %d)", num, tt.min, tt.max)
				}
			}
		})
	}
}

func TestRandomLowercase(t *testing.T) {
	customLib := NewEnvOption()
	env, err := NewEnv(&customLib)
	if err != nil {
		t.Fatalf(" CEL : %v", err)
	}

	tests := []struct {
		name   string
		length int
	}{
		{"5", 5},
		{"10", 10},
		{"1", 1},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			expr := fmt.Sprintf("randomLowercase(%d)", tt.length)
			result, err := Evaluate(env, expr, map[string]interface{}{})
			if err != nil {
				t.Fatalf(": %v", err)
			}

			str, ok := result.(types.String)
			if !ok {
				t.Fatalf(" String %T", result)
			}

			if len(str) != tt.length {
				t.Errorf("randomLowercase()  = %d, want %d", len(str), tt.length)
			}

			//
			for _, c := range str {
				if c < 'a' || c > 'z' {
					t.Errorf("randomLowercase() : %c", c)
					break
				}
			}
		})
	}
}

func TestRandomUppercase(t *testing.T) {
	customLib := NewEnvOption()
	env, err := NewEnv(&customLib)
	if err != nil {
		t.Fatalf(" CEL : %v", err)
	}

	tests := []struct {
		name   string
		length int
	}{
		{"5", 5},
		{"8", 8},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			expr := fmt.Sprintf("randomUppercase(%d)", tt.length)
			result, err := Evaluate(env, expr, map[string]interface{}{})
			if err != nil {
				t.Fatalf(": %v", err)
			}

			str, ok := result.(types.String)
			if !ok {
				t.Fatalf(" String %T", result)
			}

			if len(str) != tt.length {
				t.Errorf("randomUppercase()  = %d, want %d", len(str), tt.length)
			}

			//
			for _, c := range str {
				if c < 'A' || c > 'Z' {
					t.Errorf("randomUppercase() : %c", c)
					break
				}
			}
		})
	}
}

func TestRandomString(t *testing.T) {
	customLib := NewEnvOption()
	env, err := NewEnv(&customLib)
	if err != nil {
		t.Fatalf(" CEL : %v", err)
	}

	tests := []struct {
		name   string
		length int
	}{
		{"10", 10},
		{"20", 20},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			expr := fmt.Sprintf("randomString(%d)", tt.length)
			result, err := Evaluate(env, expr, map[string]interface{}{})
			if err != nil {
				t.Fatalf(": %v", err)
			}

			str, ok := result.(types.String)
			if !ok {
				t.Fatalf(" String %T", result)
			}

			if len(str) != tt.length {
				t.Errorf("randomString()  = %d, want %d", len(str), tt.length)
			}

			//
			for _, c := range str {
				if (c < 'a' || c > 'z') && (c < 'A' || c > 'Z') && (c < '0' || c > '9') {
					t.Errorf("randomString() : %c", c)
					break
				}
			}
		})
	}
}

// =============================================================================
// eval_string.go  -
// =============================================================================

func TestIContains(t *testing.T) {
	customLib := NewEnvOption()
	env, err := NewEnv(&customLib)
	if err != nil {
		t.Fatalf(" CEL : %v", err)
	}

	tests := []struct {
		name     string
		str      string
		substr   string
		expected bool
	}{
		{"", "Hello World", "WORLD", true},
		{"", "hello world", "world", true},
		{"", "hello", "bye", false},
		{"", "hello", "", true},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			expr := `"` + tt.str + `".icontains("` + tt.substr + `")`
			result, err := Evaluate(env, expr, map[string]interface{}{})
			if err != nil {
				t.Fatalf(": %v", err)
			}

			b, ok := result.(types.Bool)
			if !ok {
				t.Fatalf(" Bool %T", result)
			}

			if bool(b) != tt.expected {
				t.Errorf("icontains() = %v, want %v", b, tt.expected)
			}
		})
	}
}

func TestSubstr(t *testing.T) {
	customLib := NewEnvOption()
	env, err := NewEnv(&customLib)
	if err != nil {
		t.Fatalf(" CEL : %v", err)
	}

	tests := []struct {
		name     string
		str      string
		start    int
		length   int
		expected string
	}{
		{"prefix", "hello world", 0, 5, "hello"},
		{"suffix", "hello world", 6, 5, "world"},
		{"single character", "test", 1, 1, "e"},
		{"sample prefix", "sample", 0, 2, "sa"},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			expr := fmt.Sprintf(`substr("%s", %d, %d)`, tt.str, tt.start, tt.length)
			result, err := Evaluate(env, expr, map[string]interface{}{})
			if err != nil {
				t.Fatalf(": %v", err)
			}

			str, ok := result.(types.String)
			if !ok {
				t.Fatalf(" String %T", result)
			}

			if string(str) != tt.expected {
				t.Errorf("substr() = %q, want %q", str, tt.expected)
			}
		})
	}
}

func TestIStartsWith(t *testing.T) {
	customLib := NewEnvOption()
	env, err := NewEnv(&customLib)
	if err != nil {
		t.Fatalf(" CEL : %v", err)
	}

	tests := []struct {
		name     string
		str      string
		prefix   string
		expected bool
	}{
		{"", "Hello World", "HELLO", true},
		{"", "hello world", "hello", true},
		{"", "hello", "world", false},
		{"", "hello", "", true},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			expr := `"` + tt.str + `".istartsWith("` + tt.prefix + `")`
			result, err := Evaluate(env, expr, map[string]interface{}{})
			if err != nil {
				t.Fatalf(": %v", err)
			}

			b, ok := result.(types.Bool)
			if !ok {
				t.Fatalf(" Bool %T", result)
			}

			if bool(b) != tt.expected {
				t.Errorf("istartsWith() = %v, want %v", b, tt.expected)
			}
		})
	}
}

// =============================================================================
//  - Evaluate
// =============================================================================

func TestEvaluate(t *testing.T) {
	customLib := NewEnvOption()
	env, err := NewEnv(&customLib)
	if err != nil {
		t.Fatalf(" CEL : %v", err)
	}

	tests := []struct {
		name     string
		expr     string
		params   map[string]interface{}
		expected interface{}
		wantErr  bool
	}{
		{
			name:     "true",
			expr:     "",
			params:   map[string]interface{}{},
			expected: true,
			wantErr:  false,
		},
		{
			name:     "",
			expr:     "true && false",
			params:   map[string]interface{}{},
			expected: false,
			wantErr:  false,
		},
		{
			name:     "",
			expr:     "1 + 2 * 3",
			params:   map[string]interface{}{},
			expected: int64(7),
			wantErr:  false,
		},
		{
			name:     "",
			expr:     `"hello" + " " + "world"`,
			params:   map[string]interface{}{},
			expected: "hello world",
			wantErr:  false,
		},
		{
			name:     "",
			expr:     "invalid syntax +++",
			params:   map[string]interface{}{},
			expected: nil,
			wantErr:  true,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			result, err := Evaluate(env, tt.expr, tt.params)

			if (err != nil) != tt.wantErr {
				t.Errorf("Evaluate() error = %v, wantErr %v", err, tt.wantErr)
				return
			}

			if tt.wantErr {
				return
			}

			//
			switch expected := tt.expected.(type) {
			case bool:
				if b, ok := result.(types.Bool); ok {
					if bool(b) != expected {
						t.Errorf("Evaluate() = %v, want %v", b, expected)
					}
				} else {
					t.Errorf("Evaluate()  Bool %T", result)
				}
			case int64:
				if i, ok := result.(types.Int); ok {
					if int64(i) != expected {
						t.Errorf("Evaluate() = %v, want %v", i, expected)
					}
				} else {
					t.Errorf("Evaluate()  Int %T", result)
				}
			case string:
				if s, ok := result.(types.String); ok {
					if string(s) != expected {
						t.Errorf("Evaluate() = %v, want %v", s, expected)
					}
				} else {
					t.Errorf("Evaluate()  String %T", result)
				}
			}
		})
	}
}

// =============================================================================
//
// =============================================================================

func TestURLTypeToString(t *testing.T) {
	tests := []struct {
		name     string
		url      *UrlType
		expected string
	}{
		{
			name: "URL",
			url: &UrlType{
				Scheme:   "https",
				Host:     "example.com:443",
				Path:     "/api/v1/users",
				Query:    "page=1&size=10",
				Fragment: "section1",
			},
			expected: "https://example.com:443/api/v1/users?page=1&size=10#section1",
		},
		{
			name: "",
			url: &UrlType{
				Scheme: "http",
				Host:   "example.com",
				Path:   "/test",
			},
			expected: "http://example.com/test",
		},
		{
			name: "",
			url: &UrlType{
				Path: "/api/test",
			},
			expected: "/api/test",
		},
		{
			name: "",
			url: &UrlType{
				Scheme: "https",
				Host:   "example.com",
				Query:  "q=test",
			},
			expected: "https://example.com?q=test",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			result := URLTypeToString(tt.url)
			if result != tt.expected {
				t.Errorf("URLTypeToString() = %q, want %q", result, tt.expected)
			}
		})
	}
}

func TestRandomStrHelpers(t *testing.T) {
	t.Run("randomLowercase", func(t *testing.T) {
		for i := 0; i < 10; i++ {
			result := randomLowercase(10)
			if len(result) != 10 {
				t.Errorf("randomLowercase(10)  = %d, want 10", len(result))
			}
			for _, c := range result {
				if c < 'a' || c > 'z' {
					t.Errorf("randomLowercase() : %c", c)
					break
				}
			}
		}
	})

	t.Run("randomUppercase", func(t *testing.T) {
		for i := 0; i < 10; i++ {
			result := randomUppercase(10)
			if len(result) != 10 {
				t.Errorf("randomUppercase(10)  = %d, want 10", len(result))
			}
			for _, c := range result {
				if c < 'A' || c > 'Z' {
					t.Errorf("randomUppercase() : %c", c)
					break
				}
			}
		}
	})

	t.Run("randomString", func(t *testing.T) {
		for i := 0; i < 10; i++ {
			result := randomString(15)
			if len(result) != 15 {
				t.Errorf("randomString(15)  = %d, want 15", len(result))
			}
			for _, c := range result {
				if (c < 'a' || c > 'z') && (c < 'A' || c > 'Z') && (c < '0' || c > '9') {
					t.Errorf("randomString() : %c", c)
					break
				}
			}
		}
	})
}

func TestCompileAndProgramOptions(t *testing.T) {
	customLib := NewEnvOption()

	t.Run("CompileOptions", func(t *testing.T) {
		opts := customLib.CompileOptions()
		if len(opts) == 0 {
			t.Error("CompileOptions() ")
		}
	})

	t.Run("ProgramOptions", func(t *testing.T) {
		// ProgramOptions()
		//  GetBaseProgramOptions()  Evaluate()
		//
		opts := customLib.ProgramOptions()
		if len(opts) != 0 {
			t.Error("ProgramOptions() ")
		}
	})

	t.Run("GetBaseProgramOptions", func(t *testing.T) {
		//  GetBaseProgramOptions()
		opts := GetBaseProgramOptions()
		if len(opts) == 0 {
			t.Error("GetBaseProgramOptions() ")
		}
	})
}

func TestUpdateCompileOptions(t *testing.T) {
	customLib := NewEnvOption()

	tests := []struct {
		name     string
		args     StrMap
		checkVar string
	}{
		{
			name: "randomInt",
			args: StrMap{
				{Key: "myrand", Value: "randomInt(1, 100)"},
			},
			checkVar: "myrand",
		},
		{
			name: "",
			args: StrMap{
				{Key: "mystr", Value: "somevalue"},
			},
			checkVar: "mystr",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			initialLen := len(customLib.envOptions)
			customLib.UpdateCompileOptions(tt.args)

			if len(customLib.envOptions) <= initialLen {
				t.Error("UpdateCompileOptions() ")
			}
		})
	}
}

func TestBcontainsBytes(t *testing.T) {
	customLib := NewEnvOption()
	env, err := NewEnv(&customLib)
	if err != nil {
		t.Fatalf(" CEL : %v", err)
	}

	tests := []struct {
		name     string
		haystack string
		needle   string
		expected bool
	}{
		{"", "hello world", "world", true},
		{"", "hello", "world", false},
		{"needle", "hello", "", true},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			expr := `b"` + tt.haystack + `".bcontains(b"` + tt.needle + `")`
			result, err := Evaluate(env, expr, map[string]interface{}{})
			if err != nil {
				t.Fatalf(": %v", err)
			}

			b, ok := result.(types.Bool)
			if !ok {
				t.Fatalf(" Bool %T", result)
			}

			if bool(b) != tt.expected {
				t.Errorf("bcontains() = %v, want %v", b, tt.expected)
			}
		})
	}
}

func TestBmatches(t *testing.T) {
	customLib := NewEnvOption()
	env, err := NewEnv(&customLib)
	if err != nil {
		t.Fatalf(" CEL : %v", err)
	}

	tests := []struct {
		name     string
		pattern  string
		text     string
		expected bool
	}{
		{"", `\d+`, "abc123", true},
		{"", `\w+@\w+\.\w+`, "test@example.com", true},
		{"", `\d+`, "abcdef", false},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			//
			pattern := strings.ReplaceAll(tt.pattern, `\`, `\\`)
			expr := `"` + pattern + `".bmatches(b"` + tt.text + `")`
			result, err := Evaluate(env, expr, map[string]interface{}{})
			if err != nil {
				t.Fatalf(": %v", err)
			}

			b, ok := result.(types.Bool)
			if !ok {
				t.Fatalf(" Bool %T", result)
			}

			if bool(b) != tt.expected {
				t.Errorf("bmatches() = %v, want %v", b, tt.expected)
			}
		})
	}
}

// =============================================================================
// HTTP
// =============================================================================

func TestParseURL(t *testing.T) {
	tests := []struct {
		name     string
		input    string
		expected *UrlType
	}{
		{
			name:  "URL",
			input: "https://example.com:443/api/v1/users?page=1&size=10#section1",
			expected: &UrlType{
				Scheme:   "https",
				Domain:   "example.com",
				Host:     "example.com:443",
				Port:     "443",
				Path:     "/api/v1/users",
				Query:    "page=1&size=10",
				Fragment: "section1",
			},
		},
		{
			name:  "HTTP URL",
			input: "http://example.com/test",
			expected: &UrlType{
				Scheme: "http",
				Domain: "example.com",
				Host:   "example.com",
				Port:   "",
				Path:   "/test",
				Query:  "",
			},
		},
		{
			name:  "",
			input: "https://example.com",
			expected: &UrlType{
				Scheme: "https",
				Domain: "example.com",
				Host:   "example.com",
				Port:   "",
				Path:   "",
			},
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			u, err := url.Parse(tt.input)
			if err != nil {
				t.Fatalf("URL : %v", err)
			}

			result := ParseURL(u)

			if result.Scheme != tt.expected.Scheme {
				t.Errorf("Scheme = %q, want %q", result.Scheme, tt.expected.Scheme)
			}
			if result.Domain != tt.expected.Domain {
				t.Errorf("Domain = %q, want %q", result.Domain, tt.expected.Domain)
			}
			if result.Host != tt.expected.Host {
				t.Errorf("Host = %q, want %q", result.Host, tt.expected.Host)
			}
			if result.Port != tt.expected.Port {
				t.Errorf("Port = %q, want %q", result.Port, tt.expected.Port)
			}
			if result.Path != tt.expected.Path {
				t.Errorf("Path = %q, want %q", result.Path, tt.expected.Path)
			}
			if result.Query != tt.expected.Query {
				t.Errorf("Query = %q, want %q", result.Query, tt.expected.Query)
			}
		})
	}
}

func TestParseRequest(t *testing.T) {
	tests := []struct {
		name        string
		method      string
		url         string
		headers     map[string]string
		body        string
		wantMethod  string
		wantPath    string
		wantHeaders int
	}{
		{
			name:   "GET",
			method: "GET",
			url:    "http://example.com/api/test",
			headers: map[string]string{
				"User-Agent": "test-agent",
				"Accept":     "application/json",
			},
			body:        "",
			wantMethod:  "GET",
			wantPath:    "/api/test",
			wantHeaders: 2,
		},
		{
			name:   "POSTBody",
			method: "POST",
			url:    "http://example.com/api/login",
			headers: map[string]string{
				"Content-Type": "application/json",
			},
			body:        `{"username":"admin","password":"123456"}`,
			wantMethod:  "POST",
			wantPath:    "/api/login",
			wantHeaders: 1,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			u, _ := url.Parse(tt.url)
			var bodyReader io.Reader
			if tt.body != "" {
				bodyReader = strings.NewReader(tt.body)
			}

			httpReq, err := http.NewRequest(tt.method, u.String(), bodyReader)
			if err != nil {
				t.Fatalf(" HTTP : %v", err)
			}

			for k, v := range tt.headers {
				httpReq.Header.Set(k, v)
			}

			req, err := ParseRequest(httpReq)
			if err != nil {
				t.Fatalf("ParseRequest() error = %v", err)
			}

			if req.Method != tt.wantMethod {
				t.Errorf("Method = %q, want %q", req.Method, tt.wantMethod)
			}

			if req.URL.Path != tt.wantPath {
				t.Errorf("Path = %q, want %q", req.URL.Path, tt.wantPath)
			}

			if len(req.Headers) < tt.wantHeaders {
				t.Errorf("Headers count = %d, want at least %d", len(req.Headers), tt.wantHeaders)
			}

			if tt.body != "" && string(req.Body) != tt.body {
				t.Errorf("Body = %q, want %q", req.Body, tt.body)
			}
		})
	}
}

func TestGetRespBody(t *testing.T) {
	tests := []struct {
		name        string
		body        string
		compress    bool
		wantContent string
		wantErr     bool
	}{
		{
			name:        "",
			body:        "Hello, World!",
			compress:    false,
			wantContent: "Hello, World!",
			wantErr:     false,
		},
		{
			name:        "",
			body:        "",
			compress:    false,
			wantContent: "",
			wantErr:     false,
		},
		{
			name:        "JSON",
			body:        `{"status":"success","data":{"id":1}}`,
			compress:    false,
			wantContent: `{"status":"success","data":{"id":1}}`,
			wantErr:     false,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			//
			resp := &http.Response{
				Header: make(http.Header),
			}

			var bodyReader io.ReadCloser
			if tt.compress {
				resp.Header.Set("Content-Encoding", "gzip")
				//  gzip
				t.Skip("gzip ")
			} else {
				bodyReader = io.NopCloser(strings.NewReader(tt.body))
			}
			resp.Body = bodyReader

			result, err := getRespBody(resp)

			if (err != nil) != tt.wantErr {
				t.Errorf("getRespBody() error = %v, wantErr %v", err, tt.wantErr)
				return
			}

			if !tt.wantErr && string(result) != tt.wantContent {
				t.Errorf("getRespBody() = %q, want %q", result, tt.wantContent)
			}
		})
	}
}

func TestRandomStr(t *testing.T) {
	tests := []struct {
		name       string
		charset    string
		length     int
		checkRange func(c rune) bool
	}{
		{
			name:    "",
			charset: "0123456789",
			length:  10,
			checkRange: func(c rune) bool {
				return c >= '0' && c <= '9'
			},
		},
		{
			name:    "",
			charset: "abcdefghijklmnopqrstuvwxyz",
			length:  15,
			checkRange: func(c rune) bool {
				return c >= 'a' && c <= 'z'
			},
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			for i := 0; i < 5; i++ { //
				result := RandomStr(randSource, tt.charset, tt.length)

				if len(result) != tt.length {
					t.Errorf("RandomStr()  = %d, want %d", len(result), tt.length)
				}

				for _, c := range result {
					if !tt.checkRange(c) {
						t.Errorf("RandomStr() : %c", c)
						break
					}
				}
			}
		})
	}
}
