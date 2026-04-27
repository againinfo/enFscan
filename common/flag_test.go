package common

import (
	"testing"
	"time"
)

// =============================================================================
// FlagVars
// =============================================================================

func TestFlagVars_DefaultValues(t *testing.T) {
	//  flagVars
	fv := GetFlagVars()
	if fv == nil {
		t.Fatal("GetFlagVars()  nil")
	}
}

// =============================================================================
// BuildConfigFromFlags  -
// =============================================================================

func TestBuildConfigFromFlags_ScanControl(t *testing.T) {
	tests := []struct {
		name     string
		fv       *FlagVars
		validate func(*testing.T, *Config)
	}{
		{
			name: "",
			fv: &FlagVars{
				ScanMode:        "all",
				ThreadNum:       600,
				ModuleThreadNum: 20,
				TimeoutSec:      3,
				GlobalTimeout:   180,
			},
			validate: func(t *testing.T, cfg *Config) {
				if cfg.Mode != "all" {
					t.Errorf("Mode = %q, want %q", cfg.Mode, "all")
				}
				if cfg.ThreadNum != 600 {
					t.Errorf("ThreadNum = %d, want %d", cfg.ThreadNum, 600)
				}
				if cfg.ModuleThreadNum != 20 {
					t.Errorf("ModuleThreadNum = %d, want %d", cfg.ModuleThreadNum, 20)
				}
				if cfg.Timeout != 3*time.Second {
					t.Errorf("Timeout = %v, want %v", cfg.Timeout, 3*time.Second)
				}
			},
		},
		{
			name: "",
			fv: &FlagVars{
				ThreadNum:       100,
				ModuleThreadNum: 10,
				TimeoutSec:      5,
			},
			validate: func(t *testing.T, cfg *Config) {
				if cfg.ThreadNum != 100 {
					t.Errorf("ThreadNum = %d, want %d", cfg.ThreadNum, 100)
				}
				if cfg.ModuleThreadNum != 10 {
					t.Errorf("ModuleThreadNum = %d, want %d", cfg.ModuleThreadNum, 10)
				}
				if cfg.Timeout != 5*time.Second {
					t.Errorf("Timeout = %v, want %v", cfg.Timeout, 5*time.Second)
				}
			},
		},
		{
			name: "Ping",
			fv: &FlagVars{
				DisablePing: true,
			},
			validate: func(t *testing.T, cfg *Config) {
				if !cfg.DisablePing {
					t.Error("DisablePing  true")
				}
			},
		},
		{
			name: "",
			fv: &FlagVars{
				AliveOnly: true,
			},
			validate: func(t *testing.T, cfg *Config) {
				if !cfg.AliveOnly {
					t.Error("AliveOnly  true")
				}
			},
		},
		{
			name: "",
			fv: &FlagVars{
				DisableBrute: true,
				MaxRetries:   5,
			},
			validate: func(t *testing.T, cfg *Config) {
				if !cfg.DisableBrute {
					t.Error("DisableBrute  true")
				}
				if cfg.MaxRetries != 5 {
					t.Errorf("MaxRetries = %d, want %d", cfg.MaxRetries, 5)
				}
			},
		},
		{
			name: "",
			fv: &FlagVars{
				LocalPlugin: "systeminfo",
			},
			validate: func(t *testing.T, cfg *Config) {
				if !cfg.LocalMode {
					t.Error("LocalMode  true")
				}
				if cfg.LocalPlugin != "systeminfo" {
					t.Errorf("LocalPlugin = %q, want %q", cfg.LocalPlugin, "systeminfo")
				}
			},
		},
		{
			name: "",
			fv: &FlagVars{
				ScanMode: "ssh,ftp,mysql",
			},
			validate: func(t *testing.T, cfg *Config) {
				if cfg.Mode != "ssh,ftp,mysql" {
					t.Errorf("Mode = %q, want %q", cfg.Mode, "ssh,ftp,mysql")
				}
			},
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			cfg := BuildConfigFromFlags(tt.fv)
			if cfg == nil {
				t.Fatal("BuildConfigFromFlags  nil")
			}
			tt.validate(t, cfg)
		})
	}
}

// =============================================================================
// BuildConfigFromFlags  - Web
// =============================================================================

func TestBuildConfigFromFlags_WebScan(t *testing.T) {
	tests := []struct {
		name     string
		fv       *FlagVars
		validate func(*testing.T, *Config)
	}{
		{
			name: "Web",
			fv: &FlagVars{
				WebTimeout: 10,
			},
			validate: func(t *testing.T, cfg *Config) {
				if cfg.Network.WebTimeout != 10*time.Second {
					t.Errorf("WebTimeout = %v, want %v", cfg.Network.WebTimeout, 10*time.Second)
				}
			},
		},
		{
			name: "",
			fv: &FlagVars{
				MaxRedirects: 5,
			},
			validate: func(t *testing.T, cfg *Config) {
				if cfg.Network.MaxRedirects != 5 {
					t.Errorf("MaxRedirects = %d, want %d", cfg.Network.MaxRedirects, 5)
				}
			},
		},
		{
			name: "Cookie",
			fv: &FlagVars{
				Cookie: "session=abc123; token=xyz",
			},
			validate: func(t *testing.T, cfg *Config) {
				if cfg.HTTP.Cookie != "session=abc123; token=xyz" {
					t.Errorf("Cookie = %q, want %q", cfg.HTTP.Cookie, "session=abc123; token=xyz")
				}
			},
		},
		{
			name: "UserAgent",
			fv: &FlagVars{
				UserAgent: "CustomAgent/1.0",
			},
			validate: func(t *testing.T, cfg *Config) {
				if cfg.HTTP.UserAgent != "CustomAgent/1.0" {
					t.Errorf("UserAgent = %q, want %q", cfg.HTTP.UserAgent, "CustomAgent/1.0")
				}
			},
		},
		{
			name: "HTTP",
			fv: &FlagVars{
				HTTPProxy: "http://127.0.0.1:8080",
			},
			validate: func(t *testing.T, cfg *Config) {
				if cfg.Network.HTTPProxy != "http://127.0.0.1:8080" {
					t.Errorf("HTTPProxy = %q, want %q", cfg.Network.HTTPProxy, "http://127.0.0.1:8080")
				}
			},
		},
		{
			name: "SOCKS5",
			fv: &FlagVars{
				Socks5Proxy: "socks5://127.0.0.1:1080",
			},
			validate: func(t *testing.T, cfg *Config) {
				if cfg.Network.Socks5Proxy != "socks5://127.0.0.1:1080" {
					t.Errorf("Socks5Proxy = %q, want %q", cfg.Network.Socks5Proxy, "socks5://127.0.0.1:1080")
				}
			},
		},
		{
			name: "",
			fv: &FlagVars{
				Iface: "eth0",
			},
			validate: func(t *testing.T, cfg *Config) {
				if cfg.Network.Iface != "eth0" {
					t.Errorf("Iface = %q, want %q", cfg.Network.Iface, "eth0")
				}
			},
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			cfg := BuildConfigFromFlags(tt.fv)
			if cfg == nil {
				t.Fatal("BuildConfigFromFlags  nil")
			}
			tt.validate(t, cfg)
		})
	}
}

// =============================================================================
// BuildConfigFromFlags  - POC
// =============================================================================

func TestBuildConfigFromFlags_POC(t *testing.T) {
	tests := []struct {
		name     string
		fv       *FlagVars
		validate func(*testing.T, *Config)
	}{
		{
			name: "POC",
			fv: &FlagVars{
				PocPath: "/path/to/pocs",
			},
			validate: func(t *testing.T, cfg *Config) {
				if cfg.POC.PocPath != "/path/to/pocs" {
					t.Errorf("PocPath = %q, want %q", cfg.POC.PocPath, "/path/to/pocs")
				}
			},
		},
		{
			name: "POC",
			fv: &FlagVars{
				PocName: "struts,spring",
			},
			validate: func(t *testing.T, cfg *Config) {
				if cfg.POC.PocName != "struts,spring" {
					t.Errorf("PocName = %q, want %q", cfg.POC.PocName, "struts,spring")
				}
			},
		},
		{
			name: "POC",
			fv: &FlagVars{
				PocFull: true,
			},
			validate: func(t *testing.T, cfg *Config) {
				if !cfg.POC.Full {
					t.Error("POC.Full  true")
				}
			},
		},
		{
			name: "DNSLog",
			fv: &FlagVars{
				DNSLog: true,
			},
			validate: func(t *testing.T, cfg *Config) {
				if !cfg.DNSLog {
					t.Error("DNSLog  true")
				}
			},
		},
		{
			name: "POC",
			fv: &FlagVars{
				PocNum: 50,
			},
			validate: func(t *testing.T, cfg *Config) {
				if cfg.POC.Num != 50 {
					t.Errorf("PocNum = %d, want %d", cfg.POC.Num, 50)
				}
			},
		},
		{
			name: "POC",
			fv: &FlagVars{
				DisablePocScan: true,
			},
			validate: func(t *testing.T, cfg *Config) {
				if !cfg.POC.Disabled {
					t.Error("POC.Disabled  true")
				}
			},
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			cfg := BuildConfigFromFlags(tt.fv)
			if cfg == nil {
				t.Fatal("BuildConfigFromFlags  nil")
			}
			tt.validate(t, cfg)
		})
	}
}

// =============================================================================
// BuildConfigFromFlags  - Redis
// =============================================================================

func TestBuildConfigFromFlags_Redis(t *testing.T) {
	tests := []struct {
		name     string
		fv       *FlagVars
		validate func(*testing.T, *Config)
	}{
		{
			name: "Redis",
			fv: &FlagVars{
				RedisFile: "/path/to/redis.txt",
			},
			validate: func(t *testing.T, cfg *Config) {
				if cfg.Redis.File != "/path/to/redis.txt" {
					t.Errorf("RedisFile = %q, want %q", cfg.Redis.File, "/path/to/redis.txt")
				}
			},
		},
		{
			name: "Redis Shell",
			fv: &FlagVars{
				RedisShell: "192.168.1.1:4444",
			},
			validate: func(t *testing.T, cfg *Config) {
				if cfg.Redis.Shell != "192.168.1.1:4444" {
					t.Errorf("RedisShell = %q, want %q", cfg.Redis.Shell, "192.168.1.1:4444")
				}
			},
		},
		{
			name: "Redis",
			fv: &FlagVars{
				RedisWritePath: "/var/spool/cron/",
			},
			validate: func(t *testing.T, cfg *Config) {
				if cfg.Redis.WritePath != "/var/spool/cron/" {
					t.Errorf("RedisWritePath = %q, want %q", cfg.Redis.WritePath, "/var/spool/cron/")
				}
			},
		},
		{
			name: "Redis",
			fv: &FlagVars{
				RedisWriteContent: "* * * * * /bin/bash -c 'whoami'",
			},
			validate: func(t *testing.T, cfg *Config) {
				if cfg.Redis.WriteContent != "* * * * * /bin/bash -c 'whoami'" {
					t.Errorf("RedisWriteContent ")
				}
			},
		},
		{
			name: "Redis",
			fv: &FlagVars{
				RedisWriteFile: "root",
			},
			validate: func(t *testing.T, cfg *Config) {
				if cfg.Redis.WriteFile != "root" {
					t.Errorf("RedisWriteFile = %q, want %q", cfg.Redis.WriteFile, "root")
				}
			},
		},
		{
			name: "Redis",
			fv: &FlagVars{
				DisableRedis: true,
			},
			validate: func(t *testing.T, cfg *Config) {
				if !cfg.Redis.Disabled {
					t.Error("Redis.Disabled  true")
				}
			},
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			cfg := BuildConfigFromFlags(tt.fv)
			if cfg == nil {
				t.Fatal("BuildConfigFromFlags  nil")
			}
			tt.validate(t, cfg)
		})
	}
}

// =============================================================================
// BuildConfigFromFlags  -
// =============================================================================

func TestBuildConfigFromFlags_Output(t *testing.T) {
	tests := []struct {
		name     string
		fv       *FlagVars
		validate func(*testing.T, *Config)
	}{
		{
			name: "",
			fv: &FlagVars{
				Outputfile: "scan_result.txt",
			},
			validate: func(t *testing.T, cfg *Config) {
				if cfg.Output.File != "scan_result.txt" {
					t.Errorf("Output.File = %q, want %q", cfg.Output.File, "scan_result.txt")
				}
			},
		},
		{
			name: "JSON",
			fv: &FlagVars{
				OutputFormat: "json",
			},
			validate: func(t *testing.T, cfg *Config) {
				if cfg.Output.Format != "json" {
					t.Errorf("Output.Format = %q, want %q", cfg.Output.Format, "json")
				}
			},
		},
		{
			name: "CSV",
			fv: &FlagVars{
				OutputFormat: "csv",
			},
			validate: func(t *testing.T, cfg *Config) {
				if cfg.Output.Format != "csv" {
					t.Errorf("Output.Format = %q, want %q", cfg.Output.Format, "csv")
				}
			},
		},
		{
			name: "",
			fv: &FlagVars{
				DisableSave: true,
			},
			validate: func(t *testing.T, cfg *Config) {
				if !cfg.Output.DisableSave {
					t.Error("Output.DisableSave  true")
				}
			},
		},
		{
			name: "",
			fv: &FlagVars{
				Silent: true,
			},
			validate: func(t *testing.T, cfg *Config) {
				if !cfg.Output.Silent {
					t.Error("Output.Silent  true")
				}
			},
		},
		{
			name: "",
			fv: &FlagVars{
				NoColor: true,
			},
			validate: func(t *testing.T, cfg *Config) {
				if !cfg.Output.NoColor {
					t.Error("Output.NoColor  true")
				}
			},
		},
		{
			name: "",
			fv: &FlagVars{
				LogLevel: "debug",
			},
			validate: func(t *testing.T, cfg *Config) {
				if cfg.Output.LogLevel != "debug" {
					t.Errorf("Output.LogLevel = %q, want %q", cfg.Output.LogLevel, "debug")
				}
			},
		},
		{
			name: "",
			fv: &FlagVars{
				DisableProgress: true,
			},
			validate: func(t *testing.T, cfg *Config) {
				if !cfg.Output.DisableProgress {
					t.Error("Output.DisableProgress  true")
				}
				if cfg.Output.ShowProgress {
					t.Error("Output.ShowProgress  false")
				}
			},
		},
		{
			name: "",
			fv: &FlagVars{
				PerfStats: true,
			},
			validate: func(t *testing.T, cfg *Config) {
				if !cfg.Output.PerfStats {
					t.Error("Output.PerfStats  true")
				}
			},
		},
		{
			name: "-",
			fv: &FlagVars{
				Language: "zh",
			},
			validate: func(t *testing.T, cfg *Config) {
				if cfg.Output.Language != "zh" {
					t.Errorf("Output.Language = %q, want %q", cfg.Output.Language, "zh")
				}
			},
		},
		{
			name: "-",
			fv: &FlagVars{
				Language: "en",
			},
			validate: func(t *testing.T, cfg *Config) {
				if cfg.Output.Language != "en" {
					t.Errorf("Output.Language = %q, want %q", cfg.Output.Language, "en")
				}
			},
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			cfg := BuildConfigFromFlags(tt.fv)
			if cfg == nil {
				t.Fatal("BuildConfigFromFlags  nil")
			}
			tt.validate(t, cfg)
		})
	}
}

// =============================================================================
// BuildConfigFromFlags  -
// =============================================================================

func TestBuildConfigFromFlags_RateLimit(t *testing.T) {
	tests := []struct {
		name     string
		fv       *FlagVars
		validate func(*testing.T, *Config)
	}{
		{
			name: "",
			fv: &FlagVars{
				PacketRateLimit: 1000,
			},
			validate: func(t *testing.T, cfg *Config) {
				if cfg.Network.PacketRateLimit != 1000 {
					t.Errorf("PacketRateLimit = %d, want %d", cfg.Network.PacketRateLimit, 1000)
				}
			},
		},
		{
			name: "",
			fv: &FlagVars{
				MaxPacketCount: 100000,
			},
			validate: func(t *testing.T, cfg *Config) {
				if cfg.Network.MaxPacketCount != 100000 {
					t.Errorf("MaxPacketCount = %d, want %d", cfg.Network.MaxPacketCount, 100000)
				}
			},
		},
		{
			name: "ICMP",
			fv: &FlagVars{
				ICMPRate: 0.5,
			},
			validate: func(t *testing.T, cfg *Config) {
				if cfg.Network.ICMPRate != 0.5 {
					t.Errorf("ICMPRate = %f, want %f", cfg.Network.ICMPRate, 0.5)
				}
			},
		},
		{
			name: "",
			fv: &FlagVars{
				PacketRateLimit: 0,
				MaxPacketCount:  0,
			},
			validate: func(t *testing.T, cfg *Config) {
				if cfg.Network.PacketRateLimit != 0 {
					t.Errorf("PacketRateLimit = %d, want %d", cfg.Network.PacketRateLimit, 0)
				}
				if cfg.Network.MaxPacketCount != 0 {
					t.Errorf("MaxPacketCount = %d, want %d", cfg.Network.MaxPacketCount, 0)
				}
			},
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			cfg := BuildConfigFromFlags(tt.fv)
			if cfg == nil {
				t.Fatal("BuildConfigFromFlags  nil")
			}
			tt.validate(t, cfg)
		})
	}
}

// =============================================================================
// BuildConfigFromFlags  -
// =============================================================================

func TestBuildConfigFromFlags_Credentials(t *testing.T) {
	tests := []struct {
		name     string
		fv       *FlagVars
		validate func(*testing.T, *Config)
	}{
		{
			name: "",
			fv: &FlagVars{
				Username: "admin",
				Password: "password123",
			},
			validate: func(t *testing.T, cfg *Config) {
				if cfg.Credentials.Username != "admin" {
					t.Errorf("Username = %q, want %q", cfg.Credentials.Username, "admin")
				}
				if cfg.Credentials.Password != "password123" {
					t.Errorf("Password = %q, want %q", cfg.Credentials.Password, "password123")
				}
			},
		},
		{
			name: "",
			fv: &FlagVars{
				Domain: "WORKGROUP",
			},
			validate: func(t *testing.T, cfg *Config) {
				if cfg.Credentials.Domain != "WORKGROUP" {
					t.Errorf("Domain = %q, want %q", cfg.Credentials.Domain, "WORKGROUP")
				}
			},
		},
		{
			name: "SSH",
			fv: &FlagVars{
				SSHKeyPath: "/home/user/.ssh/id_rsa",
			},
			validate: func(t *testing.T, cfg *Config) {
				if cfg.Credentials.SSHKeyPath != "/home/user/.ssh/id_rsa" {
					t.Errorf("SSHKeyPath = %q, want %q", cfg.Credentials.SSHKeyPath, "/home/user/.ssh/id_rsa")
				}
			},
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			cfg := BuildConfigFromFlags(tt.fv)
			if cfg == nil {
				t.Fatal("BuildConfigFromFlags  nil")
			}
			tt.validate(t, cfg)
		})
	}
}

// =============================================================================
// BuildConfigFromFlags  -
// =============================================================================

func TestBuildConfigFromFlags_Advanced(t *testing.T) {
	tests := []struct {
		name     string
		fv       *FlagVars
		validate func(*testing.T, *Config)
	}{
		{
			name: "Shellcode",
			fv: &FlagVars{
				Shellcode: "4831c048...",
			},
			validate: func(t *testing.T, cfg *Config) {
				if cfg.Shellcode != "4831c048..." {
					t.Errorf("Shellcode = %q, want %q", cfg.Shellcode, "4831c048...")
				}
			},
		},
		{
			name: "Shell",
			fv: &FlagVars{
				ReverseShellTarget: "192.168.1.100:4444",
			},
			validate: func(t *testing.T, cfg *Config) {
				if cfg.LocalExploit.ReverseShellTarget != "192.168.1.100:4444" {
					t.Errorf("ReverseShellTarget = %q, want %q", cfg.LocalExploit.ReverseShellTarget, "192.168.1.100:4444")
				}
			},
		},
		{
			name: "SOCKS5",
			fv: &FlagVars{
				Socks5ProxyPort: 1080,
			},
			validate: func(t *testing.T, cfg *Config) {
				if cfg.Socks5ProxyPort != 1080 {
					t.Errorf("Socks5ProxyPort = %d, want %d", cfg.Socks5ProxyPort, 1080)
				}
			},
		},
		{
			name: "Shell",
			fv: &FlagVars{
				ForwardShellPort: 5555,
			},
			validate: func(t *testing.T, cfg *Config) {
				if cfg.LocalExploit.ForwardShellPort != 5555 {
					t.Errorf("ForwardShellPort = %d, want %d", cfg.LocalExploit.ForwardShellPort, 5555)
				}
			},
		},
		{
			name: "",
			fv: &FlagVars{
				PersistenceTargetFile: "/etc/crontab",
			},
			validate: func(t *testing.T, cfg *Config) {
				if cfg.PersistenceTargetFile != "/etc/crontab" {
					t.Errorf("PersistenceTargetFile = %q, want %q", cfg.PersistenceTargetFile, "/etc/crontab")
				}
			},
		},
		{
			name: "Windows PE",
			fv: &FlagVars{
				WinPEFile: "C:\\Windows\\Temp\\payload.exe",
			},
			validate: func(t *testing.T, cfg *Config) {
				if cfg.WinPEFile != "C:\\Windows\\Temp\\payload.exe" {
					t.Errorf("WinPEFile = %q, want %q", cfg.WinPEFile, "C:\\Windows\\Temp\\payload.exe")
				}
			},
		},
		{
			name: "",
			fv: &FlagVars{
				KeyloggerOutputFile: "keylog.txt",
			},
			validate: func(t *testing.T, cfg *Config) {
				if cfg.LocalExploit.KeyloggerOutputFile != "keylog.txt" {
					t.Errorf("KeyloggerOutputFile = %q, want %q", cfg.LocalExploit.KeyloggerOutputFile, "keylog.txt")
				}
			},
		},
		{
			name: "URL",
			fv: &FlagVars{
				DownloadURL:      "http://example.com/file.txt",
				DownloadSavePath: "/tmp/downloaded.txt",
			},
			validate: func(t *testing.T, cfg *Config) {
				if cfg.LocalExploit.DownloadURL != "http://example.com/file.txt" {
					t.Errorf("DownloadURL = %q, want %q", cfg.LocalExploit.DownloadURL, "http://example.com/file.txt")
				}
				if cfg.LocalExploit.DownloadSavePath != "/tmp/downloaded.txt" {
					t.Errorf("DownloadSavePath = %q, want %q", cfg.LocalExploit.DownloadSavePath, "/tmp/downloaded.txt")
				}
			},
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			cfg := BuildConfigFromFlags(tt.fv)
			if cfg == nil {
				t.Fatal("BuildConfigFromFlags  nil")
			}
			tt.validate(t, cfg)
		})
	}
}

// =============================================================================
// BuildConfigFromFlags  -
// =============================================================================

func TestBuildConfigFromFlags_Target(t *testing.T) {
	tests := []struct {
		name     string
		fv       *FlagVars
		validate func(*testing.T, *Config)
	}{
		{
			name: "",
			fv: &FlagVars{
				Ports: "22,80,443,8080",
			},
			validate: func(t *testing.T, cfg *Config) {
				if cfg.Target.Ports != "22,80,443,8080" {
					t.Errorf("Ports = %q, want %q", cfg.Target.Ports, "22,80,443,8080")
				}
			},
		},
		{
			name: "",
			fv: &FlagVars{
				Ports: "1-1000",
			},
			validate: func(t *testing.T, cfg *Config) {
				if cfg.Target.Ports != "1-1000" {
					t.Errorf("Ports = %q, want %q", cfg.Target.Ports, "1-1000")
				}
			},
		},
		{
			name: "",
			fv: &FlagVars{
				ExcludePorts: "22,23",
			},
			validate: func(t *testing.T, cfg *Config) {
				if cfg.Target.ExcludePorts != "22,23" {
					t.Errorf("ExcludePorts = %q, want %q", cfg.Target.ExcludePorts, "22,23")
				}
			},
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			cfg := BuildConfigFromFlags(tt.fv)
			if cfg == nil {
				t.Fatal("BuildConfigFromFlags  nil")
			}
			tt.validate(t, cfg)
		})
	}
}

// =============================================================================
//
// =============================================================================

func TestBuildConfigFromFlags_BoundaryValues(t *testing.T) {
	tests := []struct {
		name     string
		fv       *FlagVars
		validate func(*testing.T, *Config)
	}{
		{
			name: "",
			fv: &FlagVars{
				ThreadNum: 1,
			},
			validate: func(t *testing.T, cfg *Config) {
				if cfg.ThreadNum != 1 {
					t.Errorf("ThreadNum = %d, want %d", cfg.ThreadNum, 1)
				}
			},
		},
		{
			name: "",
			fv: &FlagVars{
				ThreadNum: 10000,
			},
			validate: func(t *testing.T, cfg *Config) {
				if cfg.ThreadNum != 10000 {
					t.Errorf("ThreadNum = %d, want %d", cfg.ThreadNum, 10000)
				}
			},
		},
		{
			name: "",
			fv: &FlagVars{
				TimeoutSec: 0,
			},
			validate: func(t *testing.T, cfg *Config) {
				if cfg.Timeout != 0 {
					t.Errorf("Timeout = %v, want %v", cfg.Timeout, 0)
				}
			},
		},
		{
			name: "",
			fv: &FlagVars{
				TimeoutSec: 300,
			},
			validate: func(t *testing.T, cfg *Config) {
				if cfg.Timeout != 300*time.Second {
					t.Errorf("Timeout = %v, want %v", cfg.Timeout, 300*time.Second)
				}
			},
		},
		{
			name: "",
			fv: &FlagVars{
				MaxRedirects: 0,
			},
			validate: func(t *testing.T, cfg *Config) {
				if cfg.Network.MaxRedirects != 0 {
					t.Errorf("MaxRedirects = %d, want %d", cfg.Network.MaxRedirects, 0)
				}
			},
		},
		{
			name: "",
			fv: &FlagVars{
				Username:  "",
				Password:  "",
				Cookie:    "",
				UserAgent: "",
			},
			validate: func(t *testing.T, cfg *Config) {
				if cfg.Credentials.Username != "" {
					t.Errorf("Username ")
				}
				if cfg.Credentials.Password != "" {
					t.Errorf("Password ")
				}
				if cfg.HTTP.Cookie != "" {
					t.Errorf("Cookie ")
				}
				if cfg.HTTP.UserAgent != "" {
					t.Errorf("UserAgent ")
				}
			},
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			cfg := BuildConfigFromFlags(tt.fv)
			if cfg == nil {
				t.Fatal("BuildConfigFromFlags  nil")
			}
			tt.validate(t, cfg)
		})
	}
}

// =============================================================================
//
// =============================================================================

func TestBuildConfigFromFlags_Combinations(t *testing.T) {
	tests := []struct {
		name     string
		fv       *FlagVars
		validate func(*testing.T, *Config)
	}{
		{
			name: "",
			fv: &FlagVars{
				ScanMode:        "all",
				ThreadNum:       500,
				ModuleThreadNum: 15,
				TimeoutSec:      5,
				DisablePing:     true,
				DisableBrute:    false,
				MaxRetries:      3,
				Ports:           "1-65535",
				WebTimeout:      10,
				MaxRedirects:    5,
				PocFull:         true,
				PocNum:          30,
				Outputfile:      "result.json",
				OutputFormat:    "json",
				Language:        "zh",
			},
			validate: func(t *testing.T, cfg *Config) {
				if cfg.Mode != "all" {
					t.Errorf("Mode = %q, want %q", cfg.Mode, "all")
				}
				if cfg.ThreadNum != 500 {
					t.Errorf("ThreadNum = %d, want %d", cfg.ThreadNum, 500)
				}
				if !cfg.DisablePing {
					t.Error("DisablePing  true")
				}
				if cfg.POC.Full != true {
					t.Error("POC.Full  true")
				}
				if cfg.Output.Format != "json" {
					t.Errorf("Output.Format = %q, want %q", cfg.Output.Format, "json")
				}
			},
		},
		{
			name: "",
			fv:   &FlagVars{},
			validate: func(t *testing.T, cfg *Config) {
				//
				if cfg == nil {
					t.Fatal("nil")
				}
			},
		},
		{
			name: "",
			fv: &FlagVars{
				HTTPProxy:   "http://127.0.0.1:8080",
				Socks5Proxy: "socks5://127.0.0.1:1080",
				WebTimeout:  30,
			},
			validate: func(t *testing.T, cfg *Config) {
				if cfg.Network.HTTPProxy != "http://127.0.0.1:8080" {
					t.Errorf("HTTPProxy = %q, want %q", cfg.Network.HTTPProxy, "http://127.0.0.1:8080")
				}
				if cfg.Network.Socks5Proxy != "socks5://127.0.0.1:1080" {
					t.Errorf("Socks5Proxy = %q, want %q", cfg.Network.Socks5Proxy, "socks5://127.0.0.1:1080")
				}
			},
		},
		{
			name: "Redis",
			fv: &FlagVars{
				RedisShell:        "192.168.1.100:4444",
				RedisWritePath:    "/var/spool/cron/",
				RedisWriteFile:    "root",
				RedisWriteContent: "* * * * * bash -i",
			},
			validate: func(t *testing.T, cfg *Config) {
				if cfg.Redis.Shell != "192.168.1.100:4444" {
					t.Errorf("Redis.Shell = %q", cfg.Redis.Shell)
				}
				if cfg.Redis.WritePath != "/var/spool/cron/" {
					t.Errorf("Redis.WritePath = %q", cfg.Redis.WritePath)
				}
			},
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			cfg := BuildConfigFromFlags(tt.fv)
			if cfg == nil {
				t.Fatal("BuildConfigFromFlags  nil")
			}
			tt.validate(t, cfg)
		})
	}
}

// =============================================================================
// checkParameterConflicts
// =============================================================================

func TestCheckParameterConflicts(t *testing.T) {
	// flagVars
	originalFlagVars := flagVars

	tests := []struct {
		name      string
		fv        *FlagVars
		wantError bool
	}{
		{
			name: "",
			fv: &FlagVars{
				ScanMode: "all",
			},
			wantError: false,
		},
		{
			name: "",
			fv: &FlagVars{
				LocalPlugin: "systeminfo,avdetect",
			},
			wantError: true,
		},
		{
			name: "",
			fv: &FlagVars{
				LocalPlugin: "systeminfo;avdetect",
			},
			wantError: true,
		},
		{
			name: "",
			fv: &FlagVars{
				LocalPlugin: "systeminfo avdetect",
			},
			wantError: true,
		},
		{
			name: "",
			fv: &FlagVars{
				LocalPlugin: "systeminfo|avdetect",
			},
			wantError: true,
		},
		{
			name: "-",
			fv: &FlagVars{
				LocalPlugin: "systeminfo",
			},
			wantError: false,
		},
		{
			name: "AliveOnlyICMP",
			fv: &FlagVars{
				AliveOnly: true,
				ScanMode:  "icmp",
			},
			wantError: false, //
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			// flagVars
			flagVars = tt.fv

			err := checkParameterConflicts()

			if tt.wantError && err == nil {
				t.Error("")
			}
			if !tt.wantError && err != nil {
				t.Errorf(": %v", err)
			}
		})
	}

	// flagVars
	flagVars = originalFlagVars
}
