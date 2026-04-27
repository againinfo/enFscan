package common

import (
	"time"

	"github.com/shadow1ng/fscan/common/config"
)

/*
config_struct.go -


-
-
-  AdvancedConfig
*/

// =============================================================================
// Config -
// =============================================================================

// Config  -
type Config struct {
	//  -
	Timeout         time.Duration //
	ThreadNum       int           //
	ModuleThreadNum int           //
	DisableBrute    bool          //
	DisablePing     bool          // Ping

	//
	Mode        string //
	LocalMode   bool   //
	LocalPlugin string //
	AliveOnly   bool   //
	MaxRetries  int    //

	// AdvancedConfig
	Shellcode             string           // Shellcode
	LocalPluginsList      []string         //
	DNSLog                bool             // DNSLog
	PersistenceTargetFile string           //
	WinPEFile             string           // WinPE
	PortMap               map[int][]string //
	DefaultMap            []string         //

	//  -
	Credentials  CredentialConfig
	Network      NetworkConfig
	Output       OutputConfig
	POC          POCConfig
	Redis        RedisConfig
	HTTP         HTTPConfig
	LocalExploit LocalExploitConfig
	Target       TargetConfig //

	// SOCKS5
	Socks5ProxyPort int // SOCKS5
}

// TargetConfig
type TargetConfig struct {
	Ports        string //
	ExcludePorts string //
}

// CredentialConfig
type CredentialConfig struct {
	Username      string
	Password      string
	Domain        string
	Userdict      map[string][]string
	Passwords     []string
	UserPassPairs []config.CredentialPair
	HashValues    []string
	HashBytes     [][]byte
	SSHKeyPath    string
}

// NetworkConfig
type NetworkConfig struct {
	HTTPProxy       string
	Socks5Proxy     string
	Iface           string
	WebTimeout      time.Duration
	MaxRedirects    int
	PacketRateLimit int64
	MaxPacketCount  int64
	ICMPRate        float64
}

// OutputConfig
type OutputConfig struct {
	File            string
	Format          string
	DisableSave     bool
	NoColor         bool
	Silent          bool
	DisableProgress bool
	ShowProgress    bool
	LogLevel        string
	Language        string
	PerfStats       bool
}

// POCConfig POC
type POCConfig struct {
	PocPath  string // POC
	PocName  string // POC
	Full     bool   // POC
	Num      int    // POC
	Disabled bool   // POC
}

// RedisConfig Redis
type RedisConfig struct {
	Disabled     bool   // Redis
	File         string // SSH
	Shell        string // Shell
	WritePath    string //
	WriteContent string //
	WriteFile    string //
}

// HTTPConfig HTTP
type HTTPConfig struct {
	Cookie    string // Cookie
	UserAgent string // User-Agent
	Accept    string // Accept
}

// LocalExploitConfig
type LocalExploitConfig struct {
	ReverseShellTarget  string // Shell
	ForwardShellPort    int    // Shell
	KeyloggerOutputFile string //
	DownloadURL         string // URL
	DownloadSavePath    string //
}

// NewConfig ConfigBuildConfigFromFlags
func NewConfig() *Config {
	return &Config{
		//  -
		Timeout:         time.Duration(DefaultTimeout) * time.Second,
		ThreadNum:       DefaultThreadNum,
		ModuleThreadNum: 10,
		DisableBrute:    false,
		DisablePing:     false,

		//
		Mode:       DefaultScanMode,
		LocalMode:  false,
		AliveOnly:  false,
		MaxRetries: 3,

		//  -
		PortMap:    config.DefaultPortMap,
		DefaultMap: config.DefaultProbeMap,

		//  -
		Credentials: CredentialConfig{
			Userdict:      config.DefaultUserDict,
			Passwords:     config.DefaultPasswords,
			UserPassPairs: nil,
		},
		Network: NetworkConfig{
			WebTimeout:   time.Duration(5) * time.Second,
			MaxRedirects: 10,
			ICMPRate:     0.1,
		},
		Output: OutputConfig{
			File:         "result.txt",
			Format:       "txt",
			ShowProgress: true,
			LogLevel:     DefaultLogLevel,
			Language:     DefaultLanguage,
		},
		POC: POCConfig{
			Num: 20,
		},
		LocalExploit: LocalExploitConfig{
			ForwardShellPort: 4444,
		},
	}
}
