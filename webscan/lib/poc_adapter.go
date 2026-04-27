package lib

import (
	"fmt"
	"strings"

	"gopkg.in/yaml.v2"
)

// PocFormat POC
type PocFormat string

const (
	// FormatFscan fscan
	FormatFscan PocFormat = "fscan"
	// FormatNuclei Nuclei
	FormatNuclei PocFormat = "nuclei"
	// FormatXray xray
	FormatXray PocFormat = "xray"
	// FormatAfrog afrog
	FormatAfrog PocFormat = "afrog"
	// FormatUnknown
	FormatUnknown PocFormat = "unknown"
)

// UniversalPoc POC -
type UniversalPoc interface {
	GetName() string           // POC
	GetFormat() PocFormat      //
	ToFscanPoc() (*Poc, error) // fscan
}

// DetectPocFormat POC
// YAML
func DetectPocFormat(data []byte) PocFormat {
	var raw map[string]interface{}
	if err := yaml.Unmarshal(data, &raw); err != nil {
		return FormatUnknown
	}

	// afrogid + info + rules() + expression
	//  afrog id  info
	if _, hasID := raw["id"]; hasID {
		if _, hasInfo := raw["info"]; hasInfo {
			if rules, hasRules := raw["rules"]; hasRules {
				//  rules xray/afrog
				if _, isMap := rules.(map[interface{}]interface{}); isMap {
					return FormatAfrog
				}
			}
		}
	}

	// Nucleiid + info + http()
	if _, hasID := raw["id"]; hasID {
		if _, hasInfo := raw["info"]; hasInfo {
			if _, hasHTTP := raw["http"]; hasHTTP {
				return FormatNuclei
			}
		}
	}

	// xrayname + transport + rules()
	if _, hasName := raw["name"]; hasName {
		if _, hasTransport := raw["transport"]; hasTransport {
			if rules, hasRules := raw["rules"]; hasRules {
				//  rules
				if _, isMap := rules.(map[interface{}]interface{}); isMap {
					return FormatXray
				}
			}
			return FormatXray
		}
	}

	// fscanname + rules()  groups
	if _, hasName := raw["name"]; hasName {
		if rules, hasRules := raw["rules"]; hasRules {
			//  rules fscan
			if _, isArray := rules.([]interface{}); isArray {
				return FormatFscan
			}
		}
		if _, hasGroups := raw["groups"]; hasGroups {
			return FormatFscan
		}
	}

	return FormatUnknown
}

// LoadUniversalPoc POC
func LoadUniversalPoc(filename string, data []byte) (UniversalPoc, error) {
	format := DetectPocFormat(data)

	switch format {
	case FormatFscan:
		return loadFscanPoc(data)
	case FormatNuclei:
		return loadNucleiPoc(data)
	case FormatXray:
		return loadXrayPoc(data)
	case FormatAfrog:
		return loadAfrogPoc(data)
	default:
		return nil, fmt.Errorf("POC: %s", filename)
	}
}

// ============= fscan =============

// FscanPocAdapter fscan
type FscanPocAdapter struct {
	*Poc
}

func loadFscanPoc(data []byte) (*FscanPocAdapter, error) {
	var poc Poc
	if err := yaml.Unmarshal(data, &poc); err != nil {
		return nil, fmt.Errorf("fscan: %w", err)
	}
	return &FscanPocAdapter{&poc}, nil
}

// GetName POC
func (f *FscanPocAdapter) GetName() string {
	return f.Name
}

// GetFormat POC
func (f *FscanPocAdapter) GetFormat() PocFormat {
	return FormatFscan
}

// ToFscanPoc Fscan POC
func (f *FscanPocAdapter) ToFscanPoc() (*Poc, error) {
	return f.Poc, nil
}

// ============= Nuclei =============

// NucleiPoc NucleiHTTP
type NucleiPoc struct {
	ID   string `yaml:"id"`
	Info struct {
		Name        string   `yaml:"name"`
		Author      string   `yaml:"author"`
		Severity    string   `yaml:"severity"`
		Description string   `yaml:"description"`
		Reference   []string `yaml:"reference"`
	} `yaml:"info"`
	HTTP []struct {
		Method   string            `yaml:"method"`
		Path     []string          `yaml:"path"`
		Headers  map[string]string `yaml:"headers"`
		Body     string            `yaml:"body"`
		Matchers []struct {
			Type      string   `yaml:"type"`
			Words     []string `yaml:"words"`
			Status    []int    `yaml:"status"`
			Regex     []string `yaml:"regex"`
			Condition string   `yaml:"condition"`
			Part      string   `yaml:"part"`
		} `yaml:"matchers"`
		MatchersCondition string `yaml:"matchers-condition"`
	} `yaml:"http"`
}

// NucleiPocAdapter Nuclei
type NucleiPocAdapter struct {
	*NucleiPoc
}

func loadNucleiPoc(data []byte) (*NucleiPocAdapter, error) {
	var poc NucleiPoc
	if err := yaml.Unmarshal(data, &poc); err != nil {
		return nil, fmt.Errorf("nuclei: %w", err)
	}
	return &NucleiPocAdapter{&poc}, nil
}

// GetName POCInfo.NameID
func (n *NucleiPocAdapter) GetName() string {
	if n.Info.Name != "" {
		return n.Info.Name
	}
	return n.ID
}

// GetFormat POC
func (n *NucleiPocAdapter) GetFormat() PocFormat {
	return FormatNuclei
}

// ToFscanPoc Nucleifscan
func (n *NucleiPocAdapter) ToFscanPoc() (*Poc, error) {
	poc := &Poc{
		Name: n.GetName(),
		Detail: Detail{
			Author:      n.Info.Author,
			Description: n.Info.Description,
			Links:       n.Info.Reference,
		},
	}

	// HTTP
	for _, httpReq := range n.HTTP {
		// NucleimethodGET
		method := httpReq.Method
		if method == "" {
			method = "GET"
		}

		// Nucleipathpathrule
		paths := httpReq.Path
		if len(paths) == 0 {
			paths = []string{"{{BaseURL}}"}
		}

		for _, path := range paths {
			rule := Rules{
				Method:  method,
				Path:    path,
				Headers: httpReq.Headers,
				Body:    httpReq.Body,
			}

			// matchersexpression
			if len(httpReq.Matchers) > 0 {
				expr := convertNucleiMatchers(httpReq.Matchers, httpReq.MatchersCondition)
				rule.Expression = expr
			} else {
				// 200
				rule.Expression = "response.status == 200"
			}

			poc.Rules = append(poc.Rules, rule)
		}
	}

	if len(poc.Rules) == 0 {
		return nil, fmt.Errorf("nucleiHTTP")
	}

	return poc, nil
}

// convertNucleiMatchers Nuclei matchersfscan expression
func convertNucleiMatchers(matchers []struct {
	Type      string   `yaml:"type"`
	Words     []string `yaml:"words"`
	Status    []int    `yaml:"status"`
	Regex     []string `yaml:"regex"`
	Condition string   `yaml:"condition"`
	Part      string   `yaml:"part"`
}, matchersCondition string) string {
	var conditions []string

	for _, m := range matchers {
		var matcherConds []string

		switch m.Type {
		case "word":
			for _, word := range m.Words {
				//
				escapedWord := strings.ReplaceAll(word, `"`, `\"`)
				matcherConds = append(matcherConds, fmt.Sprintf(`response.body.bcontains(b"%s")`, escapedWord))
			}
		case "status":
			for _, status := range m.Status {
				matcherConds = append(matcherConds, fmt.Sprintf("response.status == %d", status))
			}
		case "regex":
			for _, pattern := range m.Regex {
				// bmatches
				escapedPattern := strings.ReplaceAll(pattern, `"`, `\"`)
				matcherConds = append(matcherConds, fmt.Sprintf(`response.body.bmatches(b"%s")`, escapedPattern))
			}
		case "dsl":
			// DSL
			matcherConds = append(matcherConds, "response.status == 200")
		}

		// matcher
		if len(matcherConds) > 0 {
			connector := " && "
			if m.Condition == "or" {
				connector = " || "
			}

			if len(matcherConds) == 1 {
				conditions = append(conditions, matcherConds[0])
			} else {
				combined := "(" + strings.Join(matcherConds, connector) + ")"
				conditions = append(conditions, combined)
			}
		}
	}

	//
	if len(conditions) == 0 {
		return "response.status == 200"
	}
	if len(conditions) == 1 {
		return conditions[0]
	}

	// matcher
	connector := " && "
	if matchersCondition == "or" {
		connector = " || "
	}

	return strings.Join(conditions, connector)
}

// ============= xray =============

// XrayPoc xray POC
type XrayPoc struct {
	Name       string                 `yaml:"name"`
	Transport  string                 `yaml:"transport"`
	Set        map[string]interface{} `yaml:"set"`
	Rules      map[string]XrayRule    `yaml:"rules"`
	Expression string                 `yaml:"expression"`
	Detail     Detail                 `yaml:"detail"`
}

// XrayRule xray
type XrayRule struct {
	Request struct {
		Cache           bool              `yaml:"cache"`
		Method          string            `yaml:"method"`
		Path            string            `yaml:"path"`
		Headers         map[string]string `yaml:"headers"`
		Body            string            `yaml:"body"`
		FollowRedirects bool              `yaml:"follow_redirects"`
	} `yaml:"request"`
	Expression string                 `yaml:"expression"`
	Output     map[string]interface{} `yaml:"output"`
}

// XrayPocAdapter xray
type XrayPocAdapter struct {
	*XrayPoc
}

func loadXrayPoc(data []byte) (*XrayPocAdapter, error) {
	var poc XrayPoc
	if err := yaml.Unmarshal(data, &poc); err != nil {
		return nil, fmt.Errorf("xray: %w", err)
	}
	return &XrayPocAdapter{&poc}, nil
}

// GetName POC
func (x *XrayPocAdapter) GetName() string {
	return x.Name
}

// GetFormat POC
func (x *XrayPocAdapter) GetFormat() PocFormat {
	return FormatXray
}

// ToFscanPoc xrayfscan
func (x *XrayPocAdapter) ToFscanPoc() (*Poc, error) {
	poc := &Poc{
		Name:   x.Name,
		Detail: x.Detail,
	}

	// xrayset
	if len(x.Set) > 0 {
		poc.Set = make(StrMap, 0, len(x.Set))
		for k, v := range x.Set {
			poc.Set = append(poc.Set, StrItem{
				Key:   k,
				Value: fmt.Sprintf("%v", v),
			})
		}
	}

	//  rules (r0, r1, r2...)
	for i := 0; ; i++ {
		key := fmt.Sprintf("r%d", i)
		rule, exists := x.Rules[key]
		if !exists {
			break
		}

		//  request  fscan Rule
		fscanRule := Rules{
			Method:          rule.Request.Method,
			Path:            rule.Request.Path,
			Headers:         rule.Request.Headers,
			Body:            rule.Request.Body,
			FollowRedirects: rule.Request.FollowRedirects,
			Expression:      rule.Expression,
		}

		// expression200
		if fscanRule.Expression == "" {
			fscanRule.Expression = "response.status == 200"
		}

		poc.Rules = append(poc.Rules, fscanRule)
	}

	if len(poc.Rules) == 0 {
		return nil, fmt.Errorf("xray POC")
	}

	return poc, nil
}

// ============= afrog =============

// AfrogPoc afrog POC Nuclei + xray
type AfrogPoc struct {
	ID   string `yaml:"id"`
	Info struct {
		Name        string   `yaml:"name"`
		Author      string   `yaml:"author"`
		Severity    string   `yaml:"severity"`
		Verified    bool     `yaml:"verified"`
		Description string   `yaml:"description"`
		Reference   []string `yaml:"reference"`
		Tags        string   `yaml:"tags"`
		Created     string   `yaml:"created"`
	} `yaml:"info"`
	Set        map[string]interface{} `yaml:"set"`
	Rules      map[string]XrayRule    `yaml:"rules"` //  xray  rule
	Expression string                 `yaml:"expression"`
}

// AfrogPocAdapter afrog
type AfrogPocAdapter struct {
	*AfrogPoc
}

func loadAfrogPoc(data []byte) (*AfrogPocAdapter, error) {
	var poc AfrogPoc
	if err := yaml.Unmarshal(data, &poc); err != nil {
		return nil, fmt.Errorf("afrog: %w", err)
	}
	return &AfrogPocAdapter{&poc}, nil
}

// GetName POCInfo.NameID
func (a *AfrogPocAdapter) GetName() string {
	if a.Info.Name != "" {
		return a.Info.Name
	}
	return a.ID
}

// GetFormat POC
func (a *AfrogPocAdapter) GetFormat() PocFormat {
	return FormatAfrog
}

// ToFscanPoc afrogfscan
func (a *AfrogPocAdapter) ToFscanPoc() (*Poc, error) {
	//  Nuclei  info
	poc := &Poc{
		Name: a.GetName(),
		Detail: Detail{
			Author:      a.Info.Author,
			Description: a.Info.Description,
			Links:       a.Info.Reference,
		},
	}

	// afrogset
	if len(a.Set) > 0 {
		poc.Set = make(StrMap, 0, len(a.Set))
		for k, v := range a.Set {
			poc.Set = append(poc.Set, StrItem{
				Key:   k,
				Value: fmt.Sprintf("%v", v),
			})
		}
	}

	//  rules xray
	for i := 0; ; i++ {
		key := fmt.Sprintf("r%d", i)
		rule, exists := a.Rules[key]
		if !exists {
			break
		}

		fscanRule := Rules{
			Method:          rule.Request.Method,
			Path:            rule.Request.Path,
			Headers:         rule.Request.Headers,
			Body:            rule.Request.Body,
			FollowRedirects: rule.Request.FollowRedirects,
			Expression:      rule.Expression,
		}

		// expression200
		if fscanRule.Expression == "" {
			fscanRule.Expression = "response.status == 200"
		}

		poc.Rules = append(poc.Rules, fscanRule)
	}

	if len(poc.Rules) == 0 {
		return nil, fmt.Errorf("afrog POC")
	}

	return poc, nil
}
