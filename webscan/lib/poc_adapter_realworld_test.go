package lib

import (
	"os"
	"testing"
)

// TestXrayRealPoc  xray POC
func TestXrayRealPoc(t *testing.T) {
	//  xray  POC
	xrayPocPath := "C:\\Users\\29037\\GolandProjects\\xray\\pocs\\74cms-sqli-1.yml"
	data, err := os.ReadFile(xrayPocPath)
	if err != nil {
		t.Skipf(" xray POC : %v", err)
		return
	}

	t.Run("", func(t *testing.T) {
		format := DetectPocFormat(data)
		if format != FormatXray {
			t.Errorf("DetectPocFormat() = %v, want %v", format, FormatXray)
		}
	})

	t.Run("POC", func(t *testing.T) {
		poc, err := LoadUniversalPoc("74cms-sqli-1.yml", data)
		if err != nil {
			t.Fatalf("LoadUniversalPoc() error = %v", err)
		}

		if poc.GetFormat() != FormatXray {
			t.Errorf("GetFormat() = %v, want %v", poc.GetFormat(), FormatXray)
		}

		if poc.GetName() != "poc-yaml-74cms-sqli-1" {
			t.Errorf("GetName() = %v, want %v", poc.GetName(), "poc-yaml-74cms-sqli-1")
		}
	})

	t.Run("fscan", func(t *testing.T) {
		poc, _ := LoadUniversalPoc("74cms-sqli-1.yml", data)
		fscanPoc, err := poc.ToFscanPoc()
		if err != nil {
			t.Fatalf("ToFscanPoc() error = %v", err)
		}

		if fscanPoc.Name != "poc-yaml-74cms-sqli-1" {
			t.Errorf("Poc.Name = %v, want %v", fscanPoc.Name, "poc-yaml-74cms-sqli-1")
		}

		// xray  r0  1  fscan rule
		if len(fscanPoc.Rules) != 1 {
			t.Errorf("len(Poc.Rules) = %v, want %v", len(fscanPoc.Rules), 1)
		}

		//  rule
		rule := fscanPoc.Rules[0]
		if rule.Method != "POST" {
			t.Errorf("Rule.Method = %v, want %v", rule.Method, "POST")
		}

		if rule.Expression == "" {
			t.Error("Rule.Expression should not be empty")
		}

		//  detail
		if fscanPoc.Detail.Author != "betta(https://github.com/betta-cyber)" {
			t.Errorf("Poc.Detail.Author = %v", fscanPoc.Detail.Author)
		}
	})
}

// TestAfrogRealPoc  afrog POC
func TestAfrogRealPoc(t *testing.T) {
	//  afrog  POC
	afrogPocPath := "C:\\Users\\29037\\GolandProjects\\afrog\\pocs\\afrog-pocs\\CNVD\\2020\\CNVD-2020-62422.yaml"
	data, err := os.ReadFile(afrogPocPath)
	if err != nil {
		t.Skipf(" afrog POC : %v", err)
		return
	}

	t.Run("", func(t *testing.T) {
		format := DetectPocFormat(data)
		if format != FormatAfrog {
			t.Errorf("DetectPocFormat() = %v, want %v", format, FormatAfrog)
		}
	})

	t.Run("POC", func(t *testing.T) {
		poc, err := LoadUniversalPoc("CNVD-2020-62422.yaml", data)
		if err != nil {
			t.Fatalf("LoadUniversalPoc() error = %v", err)
		}

		if poc.GetFormat() != FormatAfrog {
			t.Errorf("GetFormat() = %v, want %v", poc.GetFormat(), FormatAfrog)
		}

		if poc.GetName() != "oa" {
			t.Errorf("GetName() = %v, want %v", poc.GetName(), "oa")
		}
	})

	t.Run("fscan", func(t *testing.T) {
		poc, _ := LoadUniversalPoc("CNVD-2020-62422.yaml", data)
		fscanPoc, err := poc.ToFscanPoc()
		if err != nil {
			t.Fatalf("ToFscanPoc() error = %v", err)
		}

		if fscanPoc.Name != "oa" {
			t.Errorf("Poc.Name = %v", fscanPoc.Name)
		}

		// afrog  r0  1  fscan rule
		if len(fscanPoc.Rules) != 1 {
			t.Errorf("len(Poc.Rules) = %v, want %v", len(fscanPoc.Rules), 1)
		}

		//  rule
		rule := fscanPoc.Rules[0]
		if rule.Method != "GET" {
			t.Errorf("Rule.Method = %v, want %v", rule.Method, "GET")
		}

		if rule.Path == "" {
			t.Error("Rule.Path should not be empty")
		}

		if rule.Expression == "" {
			t.Error("Rule.Expression should not be empty")
		}

		//  detail
		if fscanPoc.Detail.Author != "Aquilao" {
			t.Errorf("Poc.Detail.Author = %v, want %v", fscanPoc.Detail.Author, "Aquilao")
		}
	})
}

// TestAfrogMultiRulePoc  afrog  POC
func TestAfrogMultiRulePoc(t *testing.T) {
	//  afrog POC
	afrogPocPath := "C:\\Users\\29037\\GolandProjects\\afrog\\pocs\\afrog-pocs\\CNVD\\2017\\CNVD-2017-03561.yaml"
	data, err := os.ReadFile(afrogPocPath)
	if err != nil {
		t.Skipf(" afrog POC : %v", err)
		return
	}

	t.Run("", func(t *testing.T) {
		format := DetectPocFormat(data)
		if format != FormatAfrog {
			t.Errorf("DetectPocFormat() = %v, want %v", format, FormatAfrog)
		}
	})

	t.Run("POC", func(t *testing.T) {
		poc, err := LoadUniversalPoc("CNVD-2017-03561.yaml", data)
		if err != nil {
			t.Fatalf("LoadUniversalPoc() error = %v", err)
		}

		fscanPoc, err := poc.ToFscanPoc()
		if err != nil {
			t.Fatalf("ToFscanPoc() error = %v", err)
		}

		//  POC  r0  r1
		if len(fscanPoc.Rules) != 2 {
			t.Errorf("len(Poc.Rules) = %v, want %v", len(fscanPoc.Rules), 2)
		}

		//
		if fscanPoc.Rules[0].Path != "/login.do?message={{n1}}*{{n2}}" {
			t.Errorf("Rules[0].Path = %v", fscanPoc.Rules[0].Path)
		}

		//
		if fscanPoc.Rules[1].Path != "/login/login.do?message={{n1}}*{{n2}}" {
			t.Errorf("Rules[1].Path = %v", fscanPoc.Rules[1].Path)
		}
	})
}

// TestXrayMultiRulePoc  xray  POC
func TestXrayMultiRulePoc(t *testing.T) {
	//  xray POC
	xrayPocPath := "C:\\Users\\29037\\GolandProjects\\xray\\pocs\\activemq-cve-2016-3088.yml"
	data, err := os.ReadFile(xrayPocPath)
	if err != nil {
		t.Skipf(" xray POC : %v", err)
		return
	}

	t.Run("", func(t *testing.T) {
		format := DetectPocFormat(data)
		if format != FormatXray {
			t.Errorf("DetectPocFormat() = %v, want %v", format, FormatXray)
		}
	})

	t.Run("POC", func(t *testing.T) {
		poc, err := LoadUniversalPoc("activemq-cve-2016-3088.yml", data)
		if err != nil {
			t.Fatalf("LoadUniversalPoc() error = %v", err)
		}

		fscanPoc, err := poc.ToFscanPoc()
		if err != nil {
			t.Fatalf("ToFscanPoc() error = %v", err)
		}

		//  POC  r0, r1, r2, r3
		if len(fscanPoc.Rules) != 4 {
			t.Errorf("len(Poc.Rules) = %v, want %v", len(fscanPoc.Rules), 4)
		}

		//  method
		expectedMethods := []string{"PUT", "GET", "MOVE", "GET"}
		for i, expected := range expectedMethods {
			if fscanPoc.Rules[i].Method != expected {
				t.Errorf("Rules[%d].Method = %v, want %v", i, fscanPoc.Rules[i].Method, expected)
			}
		}

		//  expression
		for i, rule := range fscanPoc.Rules {
			if rule.Expression == "" {
				t.Errorf("Rules[%d].Expression should not be empty", i)
			}
		}
	})
}

// TestFormatDetectionComparison
func TestFormatDetectionComparison(t *testing.T) {
	tests := []struct {
		name     string
		path     string
		expected PocFormat
	}{
		{
			name:     "fscan",
			path:     "C:\\Users\\29037\\GolandProjects\\fscan\\webscan\\pocs\\74cms-sqli-1.yml",
			expected: FormatFscan,
		},
		{
			name:     "xray",
			path:     "C:\\Users\\29037\\GolandProjects\\xray\\pocs\\74cms-sqli-1.yml",
			expected: FormatXray,
		},
		{
			name:     "afrog",
			path:     "C:\\Users\\29037\\GolandProjects\\afrog\\pocs\\afrog-pocs\\CNVD\\2020\\CNVD-2020-62422.yaml",
			expected: FormatAfrog,
		},
		{
			name:     "Nuclei",
			path:     "C:\\Users\\29037\\GolandProjects\\fscan\\webscan\\pocs\\test-nuclei-example.yaml",
			expected: FormatNuclei,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			data, err := os.ReadFile(tt.path)
			if err != nil {
				t.Skipf(" %s: %v", tt.path, err)
				return
			}

			format := DetectPocFormat(data)
			if format != tt.expected {
				t.Errorf("DetectPocFormat() = %v, want %v", format, tt.expected)
			}
		})
	}
}
