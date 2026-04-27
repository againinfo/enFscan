package lib

import (
	"crypto/md5" //nolint:gosec // G501: MD5POC
	"fmt"
	"math/rand" //nolint:gosec // G404: math/rand
	"net/http"
	"net/url"
	"regexp"
	"strings"
	"sync"
	"time"

	"github.com/google/cel-go/cel"
	"github.com/shadow1ng/fscan/common"
	"github.com/shadow1ng/fscan/common/i18n"
	"github.com/shadow1ng/fscan/common/output"
	"github.com/shadow1ng/fscan/webscan/fingerprint"
	exprpb "google.golang.org/genproto/googleapis/api/expr/v1alpha1"
)

// API
const (
	ceyeAPI    = "a78a1cb49d91fe09e01876078d1868b2" // CeyeAPI
	ceyeDomain = "7wtusr.ceye.io"                   // Ceye
)

// Task POC
type Task struct {
	Req *http.Request // HTTP
	Poc *Poc          // POC
}

// VulnResult
type VulnResult struct {
	Poc     *Poc                   // POC
	VulName string                 //
	Target  string                 // URL
	Details map[string]interface{} //
}

// POCContext POC
type POCContext struct {
	DNSLog  bool // DNSLog
	POCFull bool // POC
}

// CheckMultiPoc POC
// :
// - req: HTTP
// - pocs: POC
// - workers:
// - pocCtx: POC
func CheckMultiPoc(req *http.Request, pocs []*Poc, workers int, pocCtx *POCContext) {
	//
	if workers <= 0 {
		workers = 1
	}

	// POC
	tasks := make(chan Task, len(pocs))
	var wg sync.WaitGroup

	//
	for i := 0; i < workers; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			//
			for task := range tasks {
				// POC
				isVulnerable, vulName, err := executePoc(task.Req, task.Poc, pocCtx)

				//
				if err != nil {
					common.LogError(i18n.Tr("webscan_poc_exec_error", task.Poc.Name, err))
					continue
				}

				// POC(clusterpoc)
				// clusterpoc
				if isVulnerable && vulName != "" {
					//
					details := make(map[string]interface{})
					details["vulnerability_type"] = task.Poc.Name
					details["vulnerability_name"] = vulName

					//
					if task.Poc.Detail.Author != "" {
						details["author"] = task.Poc.Detail.Author
					}

					//
					if len(task.Poc.Detail.Links) != 0 {
						details["references"] = task.Poc.Detail.Links
					}

					//
					if task.Poc.Detail.Description != "" {
						details["description"] = task.Poc.Detail.Description
					}

					//
					result := &output.ScanResult{
						Time:    time.Now(),
						Type:    output.TypeVuln,
						Target:  task.Req.URL.String(),
						Status:  "vulnerable",
						Details: details,
					}
					_ = common.SaveResult(result)

					//
					logMsg := fmt.Sprintf(": %s\n  : %s\n  : %s\n  :",
						task.Req.URL,
						task.Poc.Name,
						vulName)

					//
					if task.Poc.Detail.Author != "" {
						logMsg += "\n\t:" + task.Poc.Detail.Author
					}

					//
					if len(task.Poc.Detail.Links) != 0 {
						logMsg += "\n\t:" + strings.Join(task.Poc.Detail.Links, "\n")
					}

					//
					if task.Poc.Detail.Description != "" {
						logMsg += "\n\t:" + task.Poc.Detail.Description
					}

					//
					common.LogVuln(logMsg)
				}
			}
		}()
	}

	// POC
	for _, poc := range pocs {
		tasks <- Task{
			Req: req,
			Poc: poc,
		}
	}

	//
	close(tasks)

	// POC
	wg.Wait()
}

// collectVarDeclarations POC
func collectVarDeclarations(p *Poc) []*exprpb.Decl {
	var decls []*exprpb.Decl

	//  Set
	for _, item := range p.Set {
		decls = append(decls, MakeVarDecl(item.Key, item.Value))
	}

	//  Sets
	for _, item := range p.Sets {
		value := ""
		if len(item.Value) > 0 {
			value = item.Value[0]
		}
		decls = append(decls, MakeVarDecl(item.Key, value))
	}

	return decls
}

// executePoc POC
func executePoc(oReq *http.Request, p *Poc, pocCtx *POCContext) (bool, string, error) {
	// POC
	varDecls := collectVarDeclarations(p)

	//
	env, err := ExtendEnvWithVars(varDecls)
	if err != nil {
		return false, "", fmt.Errorf(" %s: %w", p.Name, err)
	}

	//
	req, err := ParseRequest(oReq)
	if err != nil {
		return false, "", fmt.Errorf(" %s: %w", p.Name, err)
	}

	//
	variableMap := make(map[string]interface{})
	defer func() { variableMap = nil }()
	variableMap["request"] = req

	//
	for _, item := range p.Set {
		key, expression := item.Key, item.Value
		if expression == "newReverse()" {
			if !pocCtx.DNSLog {
				return false, "", nil
			}
			variableMap[key] = newReverse(pocCtx.DNSLog)
			continue
		}
		if _, err = evalset(env, variableMap, key, expression); err != nil {
			common.LogError(i18n.Tr("webscan_set_exec_error", p.Name, err))
		}
	}

	//
	if len(p.Sets) > 0 {
		success, err := clusterpoc(oReq, p, variableMap, req, env, pocCtx)
		return success, "", err
	}

	return executeRules(oReq, p, variableMap, req, env)
}

// executeRules POC
func executeRules(oReq *http.Request, p *Poc, variableMap map[string]interface{}, req *Request, env *cel.Env) (bool, string, error) {
	//
	executeRule := func(rule Rules) (bool, error) {
		Headers := cloneMap(rule.Headers)

		//
		for varName, varValue := range variableMap {
			if _, isMap := varValue.(map[string]string); isMap {
				continue
			}
			strValue := fmt.Sprintf("%v", varValue)

			// Header
			for headerKey, headerValue := range Headers {
				Headers[headerKey] = strings.ReplaceAll(headerValue, "{{"+varName+"}}", strValue)
			}

			// PathBody
			rule.Path = strings.ReplaceAll(rule.Path, "{{"+varName+"}}", strValue)
			rule.Body = strings.ReplaceAll(rule.Body, "{{"+varName+"}}", strValue)
		}

		//
		if oReq.URL.Path != "" && oReq.URL.Path != "/" {
			req.URL.Path = fmt.Sprint(oReq.URL.Path, rule.Path)
		} else {
			req.URL.Path = rule.Path
		}
		req.URL.Path = strings.ReplaceAll(req.URL.Path, " ", "%20")

		// Context
		newRequest, err := http.NewRequestWithContext(
			oReq.Context(),
			rule.Method,
			fmt.Sprintf("%s://%s%s", req.URL.Scheme, req.URL.Host, req.URL.Path),
			strings.NewReader(rule.Body),
		)
		if err != nil {
			return false, fmt.Errorf(": %w", err)
		}

		//
		newRequest.Header = oReq.Header.Clone()
		for k, v := range Headers {
			newRequest.Header.Set(k, v)
		}
		_ = Headers // Headers

		//
		resp, err := DoRequest(newRequest, rule.FollowRedirects)
		newRequest = nil
		if err != nil {
			return false, err
		}

		variableMap["response"] = resp

		//
		if rule.Search != "" {
			result := doSearch(rule.Search, GetHeader(resp.Headers)+string(resp.Body))
			if len(result) == 0 {
				return false, nil
			}
			for k, v := range result {
				variableMap[k] = v
			}
		}

		//
		out, err := Evaluate(env, rule.Expression, variableMap)
		if err != nil {
			return false, err
		}

		if flag, ok := out.Value().(bool); ok {
			return flag, nil
		}
		return false, nil
	}

	//
	executeRuleSet := func(rules []Rules) bool {
		for _, rule := range rules {
			flag, err := executeRule(rule)
			if err != nil || !flag {
				return false
			}
		}
		return true
	}

	//
	success := false
	if len(p.Rules) > 0 {
		success = executeRuleSet(p.Rules)
		return success, "", nil
	}
	for _, item := range p.Groups {
		name, rules := item.Key, item.Value
		if success = executeRuleSet(rules); success {
			return true, name, nil
		}
	}

	return false, "", nil
}

// doSearch
func doSearch(re string, body string) map[string]string {
	//
	r, err := regexp.Compile(re)
	//
	if err != nil {
		common.LogError(i18n.Tr("webscan_regex_compile_error", err))
		return nil
	}

	//
	result := r.FindStringSubmatch(body)
	names := r.SubexpNames()

	//
	if len(result) > 1 && len(names) > 1 {
		paramsMap := make(map[string]string)
		for i, name := range names {
			if i > 0 && i <= len(result) {
				// Cookie
				if strings.HasPrefix(re, "Set-Cookie:") && strings.Contains(name, "cookie") {
					paramsMap[name] = optimizeCookies(result[i])
				} else {
					paramsMap[name] = result[i]
				}
			}
		}
		return paramsMap
	}
	return nil
}

// optimizeCookies Cookie
func optimizeCookies(rawCookie string) string {
	var output strings.Builder

	// Cookie
	pairs := strings.Split(rawCookie, "; ")
	for _, pair := range pairs {
		nameVal := strings.SplitN(pair, "=", 2)
		if len(nameVal) < 2 {
			continue
		}

		// Cookie
		switch strings.ToLower(nameVal[0]) {
		case "expires", "max-age", "path", "domain",
			"version", "comment", "secure", "samesite", "httponly":
			continue
		}

		// Cookie
		if output.Len() > 0 {
			output.WriteString("; ")
		}
		output.WriteString(nameVal[0])
		output.WriteString("=")
		output.WriteString(strings.Join(nameVal[1:], "="))
	}

	return output.String()
}

// newReverse
// dnsLog
func newReverse(dnsLog bool) *Reverse {
	// DNS
	if !dnsLog {
		return &Reverse{}
	}

	//
	const (
		letters         = "1234567890abcdefghijklmnopqrstuvwxyz"
		subdomainLength = 8
	)
	//nolint:gosec,govet // G404: ; shadow: randSource
	randSource := rand.New(rand.NewSource(time.Now().UnixNano()))
	subdomain := RandomStr(randSource, letters, subdomainLength)

	// URL
	urlStr := fmt.Sprintf("http://%s.%s", subdomain, ceyeDomain)
	u, err := url.Parse(urlStr)
	// URL
	if err != nil {
		common.LogError(i18n.Tr("webscan_reverse_url_error", err))
		return &Reverse{}
	}

	//
	return &Reverse{
		URL:                urlStr,
		Domain:             u.Hostname(),
		Ip:                 u.Host,
		IsDomainNameServer: false,
	}
}

// clusterpoc POC
func clusterpoc(oReq *http.Request, p *Poc, variableMap map[string]interface{}, req *Request, env *cel.Env, pocCtx *POCContext) (success bool, err error) {
	var strMap StrMap     //
	var shiroKeyCount int // shiro key

	// POC
	for ruleIndex, rule := range p.Rules {
		// Fuzz
		if !isFuzz(rule, p.Sets) {
			// Fuzz,
			success, err = clustersend(oReq, variableMap, req, env, rule)
			if err != nil {
				return false, err
			}
			if !success {
				return false, err
			}
			continue
		}

		//
		setsMap := Combo(p.Sets)
		ruleHash := make(map[string]struct{}) //

		//
	paramLoop:
		for comboIndex, paramCombo := range setsMap {
			// Shiro Key:10key
			if p.Name == "poc-yaml-shiro-key" && !pocCtx.POCFull && comboIndex >= 10 {
				if paramCombo[1] == "cbc" {
					continue
				}
				if shiroKeyCount == 0 {
					shiroKeyCount = comboIndex
				}
				if comboIndex-shiroKeyCount >= 10 {
					break
				}
			}

			//
			currentRule := cloneRules(rule)
			var hasReplacement bool
			var currentParams StrMap
			payloads := make(map[string]interface{})
			var payloadExpr string

			//
			for i, set := range p.Sets {
				key, expr := set.Key, paramCombo[i]
				if key == "payload" {
					payloadExpr = expr
				}
				output, _ := evalset1(env, variableMap, key, expr)
				payloads[key] = output
			}

			//
			hasReplacement, currentParams = applyParametersToRule(&currentRule, p.Sets, payloads, variableMap, payloadExpr)

			//
			if !hasReplacement {
				continue
			}

			//
			ruleMD5 := getRuleHash(&currentRule)
			if _, exists := ruleHash[ruleMD5]; exists {
				continue
			}
			ruleHash[ruleMD5] = struct{}{}

			//
			success, err = clustersend(oReq, variableMap, req, env, currentRule)
			if err != nil {
				return false, err
			}

			if success {
				targetURL := fmt.Sprintf("%s://%s%s", req.URL.Scheme, req.URL.Host, req.URL.Path)

				//
				if currentRule.Continue {
					// Continue
					recordVulnerabilityResult(targetURL, p, currentParams, false)
					continue
				}

				//
				strMap = append(strMap, currentParams...)
				if ruleIndex == len(p.Rules)-1 {
					//
					recordVulnerabilityResult(targetURL, p, strMap, false)
					return false, nil
				}
				break paramLoop
			}
		}

		if !success {
			break
		}
		if rule.Continue {
			return false, nil
		}
	}

	return success, nil
}

// applyParametersToRule
// currentRule
func applyParametersToRule(
	currentRule *Rules,
	sets ListMap,
	payloads map[string]interface{},
	variableMap map[string]interface{},
	payloadExpr string,
) (hasReplacement bool, replacedParams StrMap) {
	//
	for _, set := range sets {
		paramReplaced := false
		key := set.Key
		value := fmt.Sprintf("%v", payloads[key])
		paramPattern := "{{" + key + "}}"

		// Header
		for headerKey, headerVal := range currentRule.Headers {
			if strings.Contains(headerVal, paramPattern) {
				currentRule.Headers[headerKey] = strings.ReplaceAll(headerVal, paramPattern, value)
				paramReplaced = true
			}
		}

		// Path
		if strings.Contains(currentRule.Path, paramPattern) {
			currentRule.Path = strings.ReplaceAll(currentRule.Path, paramPattern, value)
			paramReplaced = true
		}

		// Body
		if strings.Contains(currentRule.Body, paramPattern) {
			currentRule.Body = strings.ReplaceAll(currentRule.Body, paramPattern, value)
			paramReplaced = true
		}

		//
		if paramReplaced {
			hasReplacement = true
			if key == "payload" {
				// payloadpayload
				hasVarInPayload := false
				for varKey, varVal := range variableMap {
					if strings.Contains(payloadExpr, varKey) {
						hasVarInPayload = true
						replacedParams = append(replacedParams, StrItem{varKey, fmt.Sprintf("%v", varVal)})
					}
				}
				if hasVarInPayload {
					continue
				}
			}
			replacedParams = append(replacedParams, StrItem{key, value})
		}
	}

	return hasReplacement, replacedParams
}

// getRuleHash MD5
func getRuleHash(rule *Rules) string {
	//nolint:gosec // G401: MD5
	ruleDigest := md5.Sum([]byte(fmt.Sprintf("%v", rule)))
	return fmt.Sprintf("%x", ruleDigest)
}

// recordVulnerabilityResult
func recordVulnerabilityResult(targetURL string, pocDef *Poc, params StrMap, skipSave bool) {
	//
	details := make(map[string]interface{})
	details["vulnerability_type"] = pocDef.Name
	details["vulnerability_name"] = pocDef.Name // POC

	//
	if pocDef.Detail.Author != "" {
		details["author"] = pocDef.Detail.Author
	}

	//
	if len(pocDef.Detail.Links) != 0 {
		details["references"] = pocDef.Detail.Links
	}

	//
	if pocDef.Detail.Description != "" {
		details["description"] = pocDef.Detail.Description
	}

	//
	if len(params) > 0 {
		paramMap := make(map[string]string)
		for _, item := range params {
			paramMap[item.Key] = item.Value
		}
		details["parameters"] = paramMap
	}

	//
	if !skipSave {
		result := &output.ScanResult{
			Time:    time.Now(),
			Type:    output.TypeVuln,
			Target:  targetURL,
			Status:  "vulnerable",
			Details: details,
		}
		_ = common.SaveResult(result)
	}

	//
	var logMsg string
	if pocDef.Name == "poc-yaml-backup-file" || pocDef.Name == "poc-yaml-sql-file" {
		logMsg = fmt.Sprintf(" %s %s", targetURL, pocDef.Name)
	} else {
		logMsg = fmt.Sprintf(" %s %s :%v", targetURL, pocDef.Name, params)
	}

	//
	common.LogVuln(logMsg)
}

// isFuzz Fuzz
func isFuzz(rule Rules, Sets ListMap) bool {
	//
	for _, param := range Sets {
		key := param.Key
		paramPattern := "{{" + key + "}}"

		// Headers
		for _, headerValue := range rule.Headers {
			if strings.Contains(headerValue, paramPattern) {
				return true
			}
		}

		// Path
		if strings.Contains(rule.Path, paramPattern) {
			return true
		}

		// Body
		if strings.Contains(rule.Body, paramPattern) {
			return true
		}
	}
	return false
}

// Combo
func Combo(input ListMap) [][]string {
	if len(input) == 0 {
		return nil
	}

	//
	if len(input) == 1 {
		output := make([][]string, 0, len(input[0].Value))
		for _, value := range input[0].Value {
			output = append(output, []string{value})
		}
		return output
	}

	//
	subCombos := Combo(input[1:])
	return MakeData(subCombos, input[0].Value)
}

// MakeData
func MakeData(base [][]string, nextData []string) [][]string {
	//
	output := make([][]string, 0, len(base)*len(nextData))

	//
	for _, existingCombo := range base {
		for _, newValue := range nextData {
			//
			newCombo := make([]string, 0, len(existingCombo)+1)
			newCombo = append(newCombo, newValue)
			newCombo = append(newCombo, existingCombo...)
			output = append(output, newCombo)
		}
	}

	return output
}

// clustersend HTTP
func clustersend(oReq *http.Request, variableMap map[string]interface{}, req *Request, env *cel.Env, rule Rules) (bool, error) {
	//
	for varName, varValue := range variableMap {
		// map
		if _, isMap := varValue.(map[string]string); isMap {
			continue
		}

		strValue := fmt.Sprintf("%v", varValue)
		varPattern := "{{" + varName + "}}"

		// Headers
		for headerKey, headerValue := range rule.Headers {
			if strings.Contains(headerValue, varPattern) {
				rule.Headers[headerKey] = strings.ReplaceAll(headerValue, varPattern, strValue)
			}
		}

		// PathBody
		rule.Path = strings.ReplaceAll(strings.TrimSpace(rule.Path), varPattern, strValue)
		rule.Body = strings.ReplaceAll(strings.TrimSpace(rule.Body), varPattern, strValue)
	}

	//
	if oReq.URL.Path != "" && oReq.URL.Path != "/" {
		req.URL.Path = fmt.Sprint(oReq.URL.Path, rule.Path)
	} else {
		req.URL.Path = rule.Path
	}

	// URL
	req.URL.Path = strings.ReplaceAll(req.URL.Path, " ", "%20")

	// HTTPContext
	reqURL := fmt.Sprintf("%s://%s%s", req.URL.Scheme, req.URL.Host, req.URL.Path)
	newRequest, err := http.NewRequestWithContext(oReq.Context(), rule.Method, reqURL, strings.NewReader(rule.Body))
	if err != nil {
		return false, fmt.Errorf("HTTP: %w", err)
	}
	defer func() { newRequest = nil }()

	//
	newRequest.Header = oReq.Header.Clone()
	for key, value := range rule.Headers {
		newRequest.Header.Set(key, value)
	}

	//
	resp, err := DoRequest(newRequest, rule.FollowRedirects)
	if err != nil {
		return false, fmt.Errorf(": %w", err)
	}

	//
	variableMap["response"] = resp

	//
	if rule.Search != "" {
		searchContent := GetHeader(resp.Headers) + string(resp.Body)
		result := doSearch(rule.Search, searchContent)

		if len(result) > 0 {
			//
			for key, value := range result {
				variableMap[key] = value
			}
		} else {
			return false, nil
		}
	}

	// CEL
	out, err := Evaluate(env, rule.Expression, variableMap)
	if err != nil {
		if strings.Contains(err.Error(), "Syntax error") {
			common.LogError(i18n.Tr("webscan_cel_syntax_error", rule.Expression, err))
		}
		return false, err
	}

	//
	if fmt.Sprintf("%v", out) == "false" {
		return false, nil
	}

	return true, nil
}

// cloneRules Rules
// :
// - tags: Rules
// : Rules
func cloneRules(tags Rules) Rules {
	return Rules{
		Method:          tags.Method,
		Path:            tags.Path,
		Body:            tags.Body,
		Search:          tags.Search,
		FollowRedirects: tags.FollowRedirects,
		Expression:      tags.Expression,
		Headers:         cloneMap(tags.Headers),
		Continue:        tags.Continue,
	}
}

// cloneMap
func cloneMap(tags map[string]string) map[string]string {
	if tags == nil {
		return nil
	}
	cloneTags := make(map[string]string, len(tags))
	for key, value := range tags {
		cloneTags[key] = value
	}
	return cloneTags
}

// evalset CEL
func evalset(env *cel.Env, variableMap map[string]interface{}, k string, expression string) (string, error) {
	out, err := Evaluate(env, expression, variableMap)
	if err != nil {
		variableMap[k] = expression
		return expression, err
	}

	//
	switch value := out.Value().(type) {
	case *UrlType:
		variableMap[k] = URLTypeToString(value)
	case int64:
		variableMap[k] = int(value)
	default:
		variableMap[k] = fmt.Sprintf("%v", out)
	}

	return fmt.Sprintf("%v", variableMap[k]), nil
}

// evalset1 CEL
func evalset1(env *cel.Env, variableMap map[string]interface{}, k string, expression string) (string, error) {
	out, err := Evaluate(env, expression, variableMap)
	if err != nil {
		variableMap[k] = expression
	} else {
		variableMap[k] = fmt.Sprintf("%v", out)
	}
	return fmt.Sprintf("%v", variableMap[k]), err
}

// CheckInfoPoc POC
func CheckInfoPoc(infostr string) string {
	for _, poc := range fingerprint.PocDatas {
		if strings.Contains(infostr, poc.Name) {
			return poc.Alias
		}
	}
	return ""
}

// GetHeader HTTP
func GetHeader(header map[string]string) string {
	var builder strings.Builder
	for name, values := range header {
		builder.WriteString(fmt.Sprintf("%s: %s\n", name, values))
	}
	builder.WriteString("\r\n")
	return builder.String()
}
