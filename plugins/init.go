package plugins

import (
	"context"
	"strings"
	"sync"

	"github.com/shadow1ng/fscan/common"
)

// Plugin
type Plugin interface {
	Name() string
	Scan(ctx context.Context, info *common.HostInfo, config *common.Config, state *common.State) *Result
}

// BasePlugin name
type BasePlugin struct {
	name string
}

// NewBasePlugin
func NewBasePlugin(name string) BasePlugin {
	return BasePlugin{name: name}
}

// Name Plugin
func (b BasePlugin) Name() string {
	return b.name
}

// ResultType
type ResultType string

const (
	ResultTypeCredential ResultType = "credential" //
	ResultTypeService    ResultType = "service"    //
	ResultTypeVuln       ResultType = "vuln"       //
	ResultTypeWeb        ResultType = "web"        // Web
)

// Result
type Result struct {
	Type     ResultType
	Success  bool
	Skipped  bool //
	Service  string
	Username string
	Password string
	Banner   string
	Output   string // web/local
	Error    error

	// Web
	Title        string   //
	Status       int      // HTTP
	Server       string   //
	Length       int      //
	VulInfo      string   //
	Fingerprints []string //
}

// Exploiter
type Exploiter interface {
	Exploit(ctx context.Context, info *common.HostInfo, creds Credential, config *common.Config) *ExploitResult
}

// ExploitResult
type ExploitResult struct {
	Success bool
	Output  string
	Error   error
}

// Credential
type Credential struct {
	Username string
	Password string
	KeyData  []byte
}

// PluginInfo
type PluginInfo struct {
	factory func() Plugin
	ports   []int
	types   []string //
}

const (
	PluginTypeWeb     = "web"     // Web
	PluginTypeLocal   = "local"   //
	PluginTypeService = "service" //
)

var (
	plugins = make(map[string]*PluginInfo)
	mutex   sync.RWMutex
)

// RegisterWithPorts
func RegisterWithPorts(name string, factory func() Plugin, ports []int) {
	RegisterWithTypes(name, factory, ports, []string{PluginTypeService})
}

// RegisterWithTypes
func RegisterWithTypes(name string, factory func() Plugin, ports []int, types []string) {
	mutex.Lock()
	defer mutex.Unlock()
	plugins[name] = &PluginInfo{
		factory: factory,
		ports:   ports,
		types:   types,
	}
}

// HasType
func HasType(pluginName string, typeName string) bool {
	mutex.RLock()
	defer mutex.RUnlock()

	if info, exists := plugins[pluginName]; exists {
		for _, t := range info.types {
			if t == typeName {
				return true
			}
		}
	}
	return false
}

// Get
func Get(name string) Plugin {
	mutex.RLock()
	defer mutex.RUnlock()

	if info, exists := plugins[name]; exists {
		return info.factory()
	}
	return nil
}

// All
func All() []string {
	mutex.RLock()
	defer mutex.RUnlock()

	names := make([]string, 0, len(plugins))
	for name := range plugins {
		names = append(names, name)
	}
	return names
}

// Exists
func Exists(name string) bool {
	mutex.RLock()
	defer mutex.RUnlock()

	_, exists := plugins[name]
	return exists
}

// GetPluginPorts
func GetPluginPorts(name string) []int {
	mutex.RLock()
	defer mutex.RUnlock()

	if info, exists := plugins[name]; exists {
		return info.ports
	}
	return []int{} //
}

// GenerateCredentials
func GenerateCredentials(service string, config *common.Config) []Credential {
	var credentials []Credential
	credConfig := config.Credentials

	//
	if len(credConfig.UserPassPairs) > 0 {
		for _, pair := range credConfig.UserPassPairs {
			credentials = append(credentials, Credential{
				Username: pair.Username,
				Password: pair.Password,
			})
		}
		return credentials
	}

	//
	users := credConfig.Userdict[service]
	if len(users) == 0 {
		users = []string{"admin", "root", "administrator", "user", "guest", ""}
	}

	passwords := credConfig.Passwords
	if len(passwords) == 0 {
		passwords = []string{"", "admin", "root", "password", "123456"}
	}

	for _, user := range users {
		for _, pass := range passwords {
			actualPass := strings.ReplaceAll(pass, "{user}", user)
			credentials = append(credentials, Credential{
				Username: user,
				Password: actualPass,
			})
		}
	}
	return credentials
}
