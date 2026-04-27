package common

import (
	"time"

	"github.com/shadow1ng/fscan/common/config"
)

/*
flag_config.go - Config

flag
*/

// =============================================================================
// FlagVars -
// =============================================================================

// FlagVars
//
//	int64  → time.Duration
type FlagVars struct {
	//
	Host             string
	ExcludeHosts     string
	ExcludeHostsFile string
	Ports            string
	ExcludePorts     string
	AddPorts         string
	HostsFile        string
	PortsFile        string

	//
	ScanMode        string
	ThreadNum       int
	ModuleThreadNum int
	TimeoutSec      int64 //  time.Duration
	GlobalTimeout   int64
	DisablePing     bool
	LocalPlugin     string
	AliveOnly       bool
	DisableBrute    bool
	MaxRetries      int

	//
	Username      string
	Password      string
	AddUsers      string
	AddPasswords  string
	UsersFile     string
	PasswordsFile string
	UserPassFile  string
	HashFile      string
	HashValue     string
	Domain        string
	SSHKeyPath    string

	// Web
	TargetURL    string
	URLsFile     string
	Cookie       string
	UserAgent    string
	Accept       string
	WebTimeout   int64 //
	MaxRedirects int
	HTTPProxy    string
	Socks5Proxy  string
	Iface        string

	// POC
	PocPath        string
	PocName        string
	PocFull        bool
	DNSLog         bool
	PocNum         int
	DisablePocScan bool

	// Redis
	RedisFile         string
	RedisShell        string
	RedisWritePath    string
	RedisWriteContent string
	RedisWriteFile    string
	DisableRedis      bool

	//
	PacketRateLimit int64
	MaxPacketCount  int64
	ICMPRate        float64

	//
	Outputfile      string
	OutputFormat    string
	DisableSave     bool
	Silent          bool
	NoColor         bool
	LogLevel        string
	DisableProgress bool
	PerfStats       bool
	Language        string

	//
	Shellcode             string
	ReverseShellTarget    string
	Socks5ProxyPort       int
	ForwardShellPort      int
	PersistenceTargetFile string
	WinPEFile             string
	KeyloggerOutputFile   string
	DownloadURL           string
	DownloadSavePath      string

	//
	ShowHelp bool
}

// =============================================================================
//  FlagVars
// =============================================================================

var flagVars = &FlagVars{}

// GetFlagVars  parse.go
func GetFlagVars() *FlagVars {
	return flagVars
}

// =============================================================================
// BuildConfigFromFlags -  FlagVars  Config
// =============================================================================

// BuildConfigFromFlags
func BuildConfigFromFlags(fv *FlagVars) *Config {
	return &Config{
		//
		Timeout:         time.Duration(fv.TimeoutSec) * time.Second,
		ThreadNum:       fv.ThreadNum,
		ModuleThreadNum: fv.ModuleThreadNum,
		DisableBrute:    fv.DisableBrute,
		DisablePing:     fv.DisablePing,

		//
		Mode:        fv.ScanMode,
		LocalMode:   fv.LocalPlugin != "",
		LocalPlugin: fv.LocalPlugin,
		AliveOnly:   fv.AliveOnly,
		MaxRetries:  fv.MaxRetries,

		//
		Shellcode:             fv.Shellcode,
		LocalPluginsList:      nil, //
		DNSLog:                fv.DNSLog,
		PersistenceTargetFile: fv.PersistenceTargetFile,
		WinPEFile:             fv.WinPEFile,
		PortMap:               config.DefaultPortMap,
		DefaultMap:            config.DefaultProbeMap,

		// SOCKS5
		Socks5ProxyPort: fv.Socks5ProxyPort,

		//
		Credentials: CredentialConfig{
			Username:      fv.Username,
			Password:      fv.Password,
			Domain:        fv.Domain,
			Userdict:      config.DefaultUserDict,
			Passwords:     config.DefaultPasswords,
			UserPassPairs: nil, //
			SSHKeyPath:    fv.SSHKeyPath,
		},
		Network: NetworkConfig{
			HTTPProxy:       fv.HTTPProxy,
			Socks5Proxy:     fv.Socks5Proxy,
			Iface:           fv.Iface,
			WebTimeout:      time.Duration(fv.WebTimeout) * time.Second,
			MaxRedirects:    fv.MaxRedirects,
			PacketRateLimit: fv.PacketRateLimit,
			MaxPacketCount:  fv.MaxPacketCount,
			ICMPRate:        fv.ICMPRate,
		},
		Output: OutputConfig{
			File:            fv.Outputfile,
			Format:          fv.OutputFormat,
			DisableSave:     fv.DisableSave,
			NoColor:         fv.NoColor,
			Silent:          fv.Silent,
			DisableProgress: fv.DisableProgress,
			ShowProgress:    !fv.DisableProgress,
			LogLevel:        fv.LogLevel,
			Language:        fv.Language,
			PerfStats:       fv.PerfStats,
		},
		POC: POCConfig{
			PocPath:  fv.PocPath,
			PocName:  fv.PocName,
			Full:     fv.PocFull,
			Num:      fv.PocNum,
			Disabled: fv.DisablePocScan,
		},
		Redis: RedisConfig{
			Disabled:     fv.DisableRedis,
			File:         fv.RedisFile,
			Shell:        fv.RedisShell,
			WritePath:    fv.RedisWritePath,
			WriteContent: fv.RedisWriteContent,
			WriteFile:    fv.RedisWriteFile,
		},
		HTTP: HTTPConfig{
			Cookie:    fv.Cookie,
			UserAgent: fv.UserAgent,
			Accept:    fv.Accept,
		},
		LocalExploit: LocalExploitConfig{
			ReverseShellTarget:  fv.ReverseShellTarget,
			ForwardShellPort:    fv.ForwardShellPort,
			KeyloggerOutputFile: fv.KeyloggerOutputFile,
			DownloadURL:         fv.DownloadURL,
			DownloadSavePath:    fv.DownloadSavePath,
		},
		Target: TargetConfig{
			Ports:        fv.Ports,
			ExcludePorts: fv.ExcludePorts,
		},
	}
}
