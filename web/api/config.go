//go:build web

package api

import (
	"net/http"
)

// ScanPreset
type ScanPreset struct {
	ID          string `json:"id"`
	Name        string `json:"name"`
	NameEn      string `json:"name_en"`
	Description string `json:"description"`
	DescEn      string `json:"description_en"`
	Ports       string `json:"ports"`
	ScanMode    string `json:"scan_mode"`
	ThreadNum   int    `json:"thread_num"`
	Timeout     int    `json:"timeout"`
}

// PluginInfo
type PluginInfo struct {
	Name        string `json:"name"`
	Type        string `json:"type"` // service, web, local
	Description string `json:"description"`
	DescEn      string `json:"description_en"`
	Enabled     bool   `json:"enabled"`
}

// ConfigHandler
type ConfigHandler struct{}

// NewConfigHandler
func NewConfigHandler() *ConfigHandler {
	return &ConfigHandler{}
}

var presets = []ScanPreset{
	{
		ID:          "quick",
		Name:        "",
		NameEn:      "Quick Scan",
		Description: "",
		DescEn:      "Scan common ports only, fastest speed",
		Ports:       "21,22,23,80,443,445,1433,3306,3389,6379,8080",
		ScanMode:    "all",
		ThreadNum:   1000,
		Timeout:     2,
	},
	{
		ID:          "standard",
		Name:        "",
		NameEn:      "Standard Scan",
		Description: "",
		DescEn:      "Scan main ports, balance between speed and coverage",
		Ports:       "21,22,23,25,80,110,135,139,143,443,445,465,587,993,995,1433,1521,3306,3389,5432,5900,6379,8080,8443,9000,27017",
		ScanMode:    "all",
		ThreadNum:   600,
		Timeout:     3,
	},
	{
		ID:          "full",
		Name:        "",
		NameEn:      "Full Scan",
		Description: "",
		DescEn:      "Scan all common ports, most comprehensive",
		Ports:       "1-1000,1433,1521,3306,3389,5432,5900,6379,8000-9000,27017",
		ScanMode:    "all",
		ThreadNum:   400,
		Timeout:     5,
	},
	{
		ID:          "stealth",
		Name:        "",
		NameEn:      "Stealth Scan",
		Description: "",
		DescEn:      "Low-speed scan, reduce detection risk",
		Ports:       "21,22,23,80,443,445,3389,8080",
		ScanMode:    "all",
		ThreadNum:   50,
		Timeout:     10,
	},
	{
		ID:          "web",
		Name:        "Web",
		NameEn:      "Web Focus",
		Description: "Web",
		DescEn:      "Focus on web services and vulnerability detection",
		Ports:       "80,443,8080,8443,8000,8888,9000,9090,9999",
		ScanMode:    "all",
		ThreadNum:   200,
		Timeout:     5,
	},
}

var plugins = []PluginInfo{
	//
	{Name: "ssh", Type: "service", Description: "SSH", DescEn: "SSH service detection and brute force", Enabled: true},
	{Name: "smb", Type: "service", Description: "SMB", DescEn: "SMB service detection and brute force", Enabled: true},
	{Name: "rdp", Type: "service", Description: "RDP", DescEn: "RDP service detection", Enabled: true},
	{Name: "mysql", Type: "service", Description: "MySQL", DescEn: "MySQL database detection and brute force", Enabled: true},
	{Name: "mssql", Type: "service", Description: "MSSQL", DescEn: "MSSQL database detection and brute force", Enabled: true},
	{Name: "postgresql", Type: "service", Description: "PostgreSQL", DescEn: "PostgreSQL database detection and brute force", Enabled: true},
	{Name: "redis", Type: "service", Description: "Redis", DescEn: "Redis service detection and unauthorized access", Enabled: true},
	{Name: "mongodb", Type: "service", Description: "MongoDB", DescEn: "MongoDB database detection", Enabled: true},
	{Name: "ftp", Type: "service", Description: "FTP", DescEn: "FTP service detection and brute force", Enabled: true},
	{Name: "telnet", Type: "service", Description: "Telnet", DescEn: "Telnet service detection", Enabled: true},

	// Web
	{Name: "webinfo", Type: "web", Description: "Web", DescEn: "Web fingerprinting", Enabled: true},
	{Name: "poc", Type: "web", Description: "POC", DescEn: "POC vulnerability detection", Enabled: true},

	//
	{Name: "avdetect", Type: "local", Description: "", DescEn: "Antivirus detection", Enabled: false},
	{Name: "cleaner", Type: "local", Description: "", DescEn: "Trace cleaning", Enabled: false},
}

// Presets
func (h *ConfigHandler) Presets(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		http.Error(w, "Method not allowed", http.StatusMethodNotAllowed)
		return
	}

	writeJSON(w, http.StatusOK, presets)
}

// Plugins
func (h *ConfigHandler) Plugins(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		http.Error(w, "Method not allowed", http.StatusMethodNotAllowed)
		return
	}

	writeJSON(w, http.StatusOK, plugins)
}
