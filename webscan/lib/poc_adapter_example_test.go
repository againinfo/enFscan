package lib

import (
	"fmt"
	"testing"
)

// TestPocAdapterExample POC
func TestPocAdapterExample(t *testing.T) {
	fmt.Println("\n==========  POC  ==========")

	// 1: fscan
	fscanYaml := `
name: poc-yaml-test-fscan
set:
  rand: randomInt(10000, 99999)
rules:
  - method: GET
    path: /api/check?id={{rand}}
    expression: |
      response.status == 200 && response.body.bcontains(b"success")
detail:
  author: fscan-dev
  description: fscan
`

	fmt.Println("1.  fscan  POC:")
	fmt.Println("   YAML:", fscanYaml[:100], "...")

	poc1, err := LoadUniversalPoc("test-fscan.yml", []byte(fscanYaml))
	if err != nil {
		t.Fatalf(": %v", err)
	}

	fmt.Printf("   ✓ : %s\n", poc1.GetFormat())
	fmt.Printf("   ✓ : %s\n", poc1.GetName())

	fscanPoc1, _ := poc1.ToFscanPoc()
	fmt.Printf("   ✓ : %d\n", len(fscanPoc1.Rules))
	fmt.Println()

	// 2: Nuclei
	nucleiYaml := `
id: test-nuclei-sqli
info:
  name: SQL Injection Detection
  author: pdteam
  severity: high
  description: Detects SQL injection vulnerabilities
  reference:
    - https://owasp.org/www-community/attacks/SQL_Injection
http:
  - method: GET
    path:
      - "{{BaseURL}}/api/user?id=1'"
      - "{{BaseURL}}/search?q=test'"
    matchers:
      - type: word
        words:
          - "SQL syntax"
          - "mysql_fetch"
        condition: or
      - type: status
        status:
          - 500
`

	fmt.Println("2.  Nuclei  POC:")
	fmt.Println("   YAML:", nucleiYaml[:100], "...")

	poc2, err := LoadUniversalPoc("test-nuclei.yaml", []byte(nucleiYaml))
	if err != nil {
		t.Fatalf(": %v", err)
	}

	fmt.Printf("   ✓ : %s\n", poc2.GetFormat())
	fmt.Printf("   ✓ : %s\n", poc2.GetName())

	fscanPoc2, _ := poc2.ToFscanPoc()
	fmt.Printf("   ✓ : %d (Nuclei2path2rule)\n", len(fscanPoc2.Rules))
	fmt.Printf("   ✓ : %s\n", fscanPoc2.Rules[0].Expression[:80]+"...")
	fmt.Println()

	// 3:
	fmt.Println("3. :")

	testCases := []struct {
		name   string
		yaml   string
		format PocFormat
	}{
		{
			"fscan",
			`name: test
rules:
  - method: GET`,
			FormatFscan,
		},
		{
			"Nuclei",
			`id: test
info:
  name: test`,
			FormatNuclei,
		},
		{
			"",
			`unknown: field`,
			FormatUnknown,
		},
	}

	for _, tc := range testCases {
		detected := DetectPocFormat([]byte(tc.yaml))
		status := "✓"
		if detected != tc.format {
			status = "✗"
		}
		fmt.Printf("   %s %s:  %s\n", status, tc.name, detected)
	}

	fmt.Println("\n==========  ==========")
}

// TestPocAdapterFeatures
func TestPocAdapterFeatures(t *testing.T) {
	fmt.Println("\n========== POC  ==========")

	nucleiYaml := `
id: features-demo
info:
  name: Feature Demo
  author: test
  severity: medium
http:
  - method: POST
    path:
      - "{{BaseURL}}/login"
    headers:
      Content-Type: application/json
    body: '{"user":"admin","pass":"test"}'
    matchers:
      - type: word
        words:
          - "success"
          - "authenticated"
        condition: and
      - type: status
        status:
          - 200
          - 302
    matchers-condition: and
`

	fmt.Println("1: Nuclei matcher ")
	poc, _ := LoadUniversalPoc("demo.yaml", []byte(nucleiYaml))
	fscanPoc, _ := poc.ToFscanPoc()

	fmt.Printf("   : Nuclei format with 2 matchers\n")
	fmt.Printf("   : fscan expression\n")
	fmt.Printf("   : %s\n", fscanPoc.Rules[0].Expression)
	fmt.Println()

	fmt.Println("2:  path ")
	multiPathYaml := `
id: multi-path-demo
info:
  name: Multi Path Demo
http:
  - method: GET
    path:
      - "{{BaseURL}}/admin"
      - "{{BaseURL}}/dashboard"
      - "{{BaseURL}}/config"
    matchers:
      - type: status
        status:
          - 200
`

	poc2, _ := LoadUniversalPoc("multi.yaml", []byte(multiPathYaml))
	fscanPoc2, _ := poc2.ToFscanPoc()

	fmt.Printf("   : 3 path\n")
	fmt.Printf("   : %d  rule\n", len(fscanPoc2.Rules))
	for i, rule := range fscanPoc2.Rules {
		fmt.Printf("      Rule %d: %s\n", i+1, rule.Path)
	}

	fmt.Println("\n==========  ==========")
}
