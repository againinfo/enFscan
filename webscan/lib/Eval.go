package lib

import (
	"bytes"
	"compress/gzip"
	"errors"
	"fmt"
	"io"
	"math/rand" //nolint:gosec // G404: math/rand
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/google/cel-go/cel"
	"github.com/google/cel-go/checker/decls"
	"github.com/google/cel-go/common/types"
	"github.com/google/cel-go/common/types/ref"
	"github.com/google/cel-go/interpreter/functions"
	"github.com/shadow1ng/fscan/common"
	"github.com/shadow1ng/fscan/common/i18n"
	exprpb "google.golang.org/genproto/googleapis/api/expr/v1alpha1"
)

// CEL
var (
	baseEnvOnce    sync.Once
	baseEnv        *cel.Env
	baseProgramOpt []cel.ProgramOption
)

// POC
var (
	pocConfigOnce sync.Once
	pocDNSLog     bool // DNSLog
)

// InitPOCConfig POC
// CELGetGlobalConfig
func InitPOCConfig(dnsLog bool) {
	pocConfigOnce.Do(func() {
		pocDNSLog = dnsLog
	})
}

// NewEnv  CEL
func NewEnv(c *CustomLib) (*cel.Env, error) {
	cachedCELEnvOnce.Do(func() {
		cachedCELEnv, cachedCELEnvErr = cel.NewEnv(cel.Lib(c))
	})
	return cachedCELEnv, cachedCELEnvErr
}

// initBaseEnv CEL
func initBaseEnv() {
	baseEnvOnce.Do(func() {
		//
		var allDeclarations []*exprpb.Decl
		allDeclarations = append(allDeclarations, registerStringDeclarations()...)
		allDeclarations = append(allDeclarations, registerEncodingDeclarations()...)
		allDeclarations = append(allDeclarations, registerCryptoDeclarations()...)
		allDeclarations = append(allDeclarations, registerRandomDeclarations()...)
		allDeclarations = append(allDeclarations, registerMiscDeclarations()...)

		//
		var allImplementations []*functions.Overload
		allImplementations = append(allImplementations, registerStringImplementations()...)
		allImplementations = append(allImplementations, registerEncodingImplementations()...)
		allImplementations = append(allImplementations, registerCryptoImplementations()...)
		allImplementations = append(allImplementations, registerRandomImplementations()...)
		allImplementations = append(allImplementations, registerMiscImplementations()...)

		//
		//nolint:staticcheck // SA1019: cel.FunctionsCEL
		baseProgramOpt = []cel.ProgramOption{cel.Functions(allImplementations...)}

		//
		var err error
		baseEnv, err = cel.NewEnv(
			cel.Container("lib"),
			cel.Types(&UrlType{}, &Request{}, &Response{}, &Reverse{}),
			//nolint:staticcheck // SA1019: cel.DeclarationsCEL
			cel.Declarations(
				decls.NewIdent("request", decls.NewObjectType("lib.Request"), nil),
				decls.NewIdent("response", decls.NewObjectType("lib.Response"), nil),
				decls.NewIdent("reverse", decls.NewObjectType("lib.Reverse"), nil),
			),
			//nolint:staticcheck // SA1019: cel.DeclarationsCEL
			cel.Declarations(allDeclarations...),
		)
		if err != nil {
			common.LogError(i18n.Tr("webscan_cel_init_failed", err))
		}
	})
}

// GetBaseEnv CEL
func GetBaseEnv() *cel.Env {
	initBaseEnv()
	return baseEnv
}

// GetBaseProgramOptions
func GetBaseProgramOptions() []cel.ProgramOption {
	initBaseEnv()
	return baseProgramOpt
}

// ExtendEnvWithVars POC
func ExtendEnvWithVars(varDecls []*exprpb.Decl) (*cel.Env, error) {
	base := GetBaseEnv()
	if base == nil {
		return nil, fmt.Errorf("CEL")
	}
	if len(varDecls) == 0 {
		return base, nil
	}
	//nolint:staticcheck // SA1019: cel.DeclarationsCEL
	return base.Extend(cel.Declarations(varDecls...))
}

// MakeVarDecl
func MakeVarDecl(key, value string) *exprpb.Decl {
	switch {
	case strings.HasPrefix(value, "randomInt"):
		//nolint:staticcheck // SA1019: decls.NewIdentCEL
		return decls.NewIdent(key, decls.Int, nil)
	case strings.HasPrefix(value, "newReverse"):
		//nolint:staticcheck // SA1019: decls.NewIdentCEL
		return decls.NewIdent(key, decls.NewObjectType("lib.Reverse"), nil)
	default:
		//nolint:staticcheck // SA1019: decls.NewIdentCEL
		return decls.NewIdent(key, decls.String, nil)
	}
}

// Evaluate  CEL
func Evaluate(env *cel.Env, expression string, params map[string]interface{}) (ref.Val, error) {
	//  true
	if expression == "" {
		return types.Bool(true), nil
	}

	//
	ast, issues := env.Compile(expression)
	if issues.Err() != nil {
		return nil, fmt.Errorf(": %w", issues.Err())
	}

	//
	program, err := env.Program(ast, GetBaseProgramOptions()...)
	if err != nil {
		return nil, fmt.Errorf(": %w", err)
	}

	//
	result, _, err := program.Eval(params)
	if err != nil {
		return nil, fmt.Errorf(": %w", err)
	}

	return result, nil
}

// URLTypeToString  TargetURL
func URLTypeToString(u *UrlType) string {
	var builder strings.Builder

	//  scheme
	if u.Scheme != "" {
		builder.WriteString(u.Scheme)
		builder.WriteByte(':')
	}

	//  host
	if u.Scheme != "" || u.Host != "" {
		if u.Host != "" || u.Path != "" {
			builder.WriteString("//")
		}
		if host := u.Host; host != "" {
			builder.WriteString(host)
		}
	}

	//  path
	path := u.Path
	if path != "" && path[0] != '/' && u.Host != "" {
		builder.WriteByte('/')
	}

	//
	if builder.Len() == 0 {
		if i := strings.IndexByte(path, ':'); i > -1 && strings.IndexByte(path[:i], '/') == -1 {
			builder.WriteString("./")
		}
	}
	builder.WriteString(path)

	//
	if u.Query != "" {
		builder.WriteByte('?')
		builder.WriteString(u.Query)
	}

	//
	if u.Fragment != "" {
		builder.WriteByte('#')
		builder.WriteString(u.Fragment)
	}

	return builder.String()
}

// CustomLib CEL
type CustomLib struct {
	envOptions     []cel.EnvOption
	programOptions []cel.ProgramOption
}

// CustomLibCELCEL
var (
	cachedCustomLib     CustomLib
	cachedCustomLibOnce sync.Once
	cachedCELEnv        *cel.Env
	cachedCELEnvOnce    sync.Once
	cachedCELEnvErr     error
)

// NewEnvOption CEL
func NewEnvOption() CustomLib {
	cachedCustomLibOnce.Do(func() {
		cachedCustomLib = createCustomLib()
	})
	return cachedCustomLib
}

// createCustomLib CustomLib
func createCustomLib() CustomLib {
	c := CustomLib{}

	//
	var allDeclarations []*exprpb.Decl
	allDeclarations = append(allDeclarations, registerStringDeclarations()...)
	allDeclarations = append(allDeclarations, registerEncodingDeclarations()...)
	allDeclarations = append(allDeclarations, registerCryptoDeclarations()...)
	allDeclarations = append(allDeclarations, registerRandomDeclarations()...)
	allDeclarations = append(allDeclarations, registerMiscDeclarations()...)

	c.envOptions = []cel.EnvOption{
		cel.Container("lib"),
		cel.Types(&UrlType{}, &Request{}, &Response{}, &Reverse{}),
		//nolint:staticcheck // SA1019: cel.DeclarationsCEL
		cel.Declarations(
			decls.NewIdent("request", decls.NewObjectType("lib.Request"), nil),
			decls.NewIdent("response", decls.NewObjectType("lib.Response"), nil),
			decls.NewIdent("reverse", decls.NewObjectType("lib.Reverse"), nil),
		),
		//nolint:staticcheck // SA1019: cel.DeclarationsCEL
		cel.Declarations(allDeclarations...),
	}

	//
	var allImplementations []*functions.Overload
	allImplementations = append(allImplementations, registerStringImplementations()...)
	allImplementations = append(allImplementations, registerEncodingImplementations()...)
	allImplementations = append(allImplementations, registerCryptoImplementations()...)
	allImplementations = append(allImplementations, registerRandomImplementations()...)
	allImplementations = append(allImplementations, registerMiscImplementations()...)

	c.programOptions = []cel.ProgramOption{
		//nolint:staticcheck // SA1019: cel.FunctionsCEL
		cel.Functions(allImplementations...),
	}

	return c
}

// CompileOptions
func (c *CustomLib) CompileOptions() []cel.EnvOption {
	return c.envOptions
}

// ProgramOptions
//
//	GetBaseProgramOptions()  Evaluate()
func (c *CustomLib) ProgramOptions() []cel.ProgramOption {
	return nil
}

// UpdateCompileOptions
func (c *CustomLib) UpdateCompileOptions(args StrMap) {
	for _, item := range args {
		key, value := item.Key, item.Value

		//
		var declaration *exprpb.Decl
		switch {
		case strings.HasPrefix(value, "randomInt"):
			// randomInt
			//nolint:staticcheck // SA1019: decls.NewIdentCEL
			declaration = decls.NewIdent(key, decls.Int, nil)
		case strings.HasPrefix(value, "newReverse"):
			// newReverse  Reverse
			//nolint:staticcheck // SA1019: decls.NewIdentCEL
			declaration = decls.NewIdent(key, decls.NewObjectType("lib.Reverse"), nil)
		default:
			//
			//nolint:staticcheck // SA1019: decls.NewIdentCEL
			declaration = decls.NewIdent(key, decls.String, nil)
		}

		//nolint:staticcheck // SA1019: cel.DeclarationsCEL
		c.envOptions = append(c.envOptions, cel.Declarations(declaration))
	}
}

//
//nolint:gosec // G404:
var (
	randSource = rand.New(rand.NewSource(time.Now().UnixNano()))
	randMu     sync.Mutex
)

// randomLowercase
func randomLowercase(n int) string {
	const lowercase = "abcdefghijklmnopqrstuvwxyz"
	randMu.Lock()
	defer randMu.Unlock()
	return RandomStr(randSource, lowercase, n)
}

// randomUppercase
func randomUppercase(n int) string {
	const uppercase = "ABCDEFGHIJKLMNOPQRSTUVWXYZ"
	randMu.Lock()
	defer randMu.Unlock()
	return RandomStr(randSource, uppercase, n)
}

// randomString
func randomString(n int) string {
	const charset = "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789"
	randMu.Lock()
	defer randMu.Unlock()
	return RandomStr(randSource, charset, n)
}

// reverseCheck  DNS
// pocDNSLogInitPOCConfig
func reverseCheck(r *Reverse, timeout int64) bool {
	//
	if ceyeAPI == "" || r.Domain == "" || !pocDNSLog {
		return false
	}

	//
	time.Sleep(time.Second * time.Duration(timeout))

	//
	sub := strings.Split(r.Domain, ".")[0]

	//  API  TargetURL
	apiURL := fmt.Sprintf("http://api.ceye.io/v1/records?token=%s&type=dns&filter=%s",
		ceyeAPI, sub)

	//
	req, _ := http.NewRequest("GET", apiURL, nil)
	resp, err := DoRequest(req, false)
	if err != nil {
		return false
	}

	//
	hasData := !bytes.Contains(resp.Body, []byte(`"data": []`))
	isOK := bytes.Contains(resp.Body, []byte(`"message": "OK"`))

	if hasData && isOK {
		common.LogDebug(apiURL)
		return true
	}
	return false
}

// RandomStr
func RandomStr(randSource *rand.Rand, letterBytes string, n int) string {
	const (
		//  6
		letterIdxBits = 6
		// 000111111
		letterIdxMask = 1<<letterIdxBits - 1
		// 63
		letterIdxMax = 63 / letterIdxBits
	)

	//
	randBytes := make([]byte, n)

	//
	for i, cache, remain := n-1, randSource.Int63(), letterIdxMax; i >= 0; {
		//
		if remain == 0 {
			cache, remain = randSource.Int63(), letterIdxMax
		}

		//
		if idx := int(cache & letterIdxMask); idx < len(letterBytes) {
			randBytes[i] = letterBytes[idx]
			i--
		}

		//
		cache >>= letterIdxBits
		remain--
	}

	return string(randBytes)
}

// DoRequest  HTTP
func DoRequest(req *http.Request, redirect bool) (*Response, error) {
	//
	if req.Body != nil && req.Body != http.NoBody {
		//  Content-Length
		req.Header.Set("Content-Length", strconv.Itoa(int(req.ContentLength)))

		//  Content-Type
		if req.Header.Get("Content-Type") == "" {
			req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		}
	}

	//
	//
	if canSend, reason := common.CanSendPacket(); !canSend {
		common.LogError(i18n.Tr("webscan_request_restricted", req.URL.String(), reason))
		return nil, fmt.Errorf(": %s", reason)
	}

	var (
		oResp *http.Response
		err   error
	)

	if redirect {
		oResp, err = Client.Do(req)
	} else {
		oResp, err = ClientNoRedirect.Do(req)
	}

	if err != nil {
		// HTTPTCP
		common.GetGlobalState().IncrementTCPFailedPacketCount()
		return nil, fmt.Errorf(": %w", err)
	}

	// HTTPTCP
	common.GetGlobalState().IncrementTCPSuccessPacketCount()
	defer func() { _ = oResp.Body.Close() }()

	//
	resp, err := ParseResponse(oResp)
	if err != nil {
		common.LogError(i18n.Tr("webscan_response_parse_failed", err))
	}

	return resp, err
}

// ParseURL  TargetURL  TargetURL
func ParseURL(u *url.URL) *UrlType {
	return &UrlType{
		Scheme:   u.Scheme,
		Domain:   u.Hostname(),
		Host:     u.Host,
		Port:     u.Port(),
		Path:     u.EscapedPath(),
		Query:    u.RawQuery,
		Fragment: u.Fragment,
	}
}

// ParseRequest  HTTP
func ParseRequest(oReq *http.Request) (*Request, error) {
	req := &Request{
		Method:      oReq.Method,
		URL:         ParseURL(oReq.URL),
		Headers:     make(map[string]string),
		ContentType: oReq.Header.Get("Content-Type"),
	}

	//
	for k := range oReq.Header {
		req.Headers[k] = oReq.Header.Get(k)
	}

	//
	if oReq.Body != nil && oReq.Body != http.NoBody {
		data, err := io.ReadAll(oReq.Body)
		if err != nil {
			return nil, fmt.Errorf(": %w", err)
		}
		req.Body = data
		//
		oReq.Body = io.NopCloser(bytes.NewBuffer(data))
	}

	return req, nil
}

// ParseResponse  HTTP
func ParseResponse(oResp *http.Response) (*Response, error) {
	resp := Response{
		Status:      int32(oResp.StatusCode),
		URL:         ParseURL(oResp.Request.URL),
		Headers:     make(map[string]string),
		ContentType: oResp.Header.Get("Content-Type"),
	}

	//
	for k := range oResp.Header {
		resp.Headers[k] = strings.Join(oResp.Header.Values(k), ";")
	}

	//
	body, err := getRespBody(oResp)
	if err != nil {
		return nil, fmt.Errorf(": %w", err)
	}
	resp.Body = body

	return &resp, nil
}

// getRespBody  HTTP  gzip
func getRespBody(oResp *http.Response) ([]byte, error) {
	//
	body, err := io.ReadAll(oResp.Body)
	if err != nil && !errors.Is(err, io.EOF) && len(body) == 0 {
		return nil, err
	}

	//  gzip
	if strings.Contains(oResp.Header.Get("Content-Encoding"), "gzip") {
		reader, err := gzip.NewReader(bytes.NewReader(body))
		if err != nil {
			return body, nil //
		}
		defer func() { _ = reader.Close() }()

		decompressed, err := io.ReadAll(reader)
		if err != nil && !errors.Is(err, io.EOF) && len(decompressed) == 0 {
			return nil, err
		}
		if len(decompressed) == 0 && len(body) != 0 {
			return body, nil
		}
		return decompressed, nil
	}

	return body, nil
}
