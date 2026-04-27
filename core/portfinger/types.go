package portfinger

import (
	"regexp"
)

// VScan
type VScan struct {
	Exclude        string
	AllProbes      []Probe
	UDPProbes      []Probe
	Probes         []Probe
	ProbesMapKName map[string]Probe
}

// MaxFallbacks  fallback  Nmap
const MaxFallbacks = 20

// Probe
type Probe struct {
	Name     string //
	Data     string //
	Protocol string //
	Ports    string //
	SSLPorts string // SSL

	TotalWaitMS  int    //
	TCPWrappedMS int    // TCP
	Rarity       int    //
	Fallback     string //

	// Fallbacks  fallback
	// : [, fallback..., NULL(TCP)]
	Fallbacks [MaxFallbacks + 1]*Probe

	Matchs *[]Match //
}

// Match
type Match struct {
	IsSoft          bool           //
	Service         string         //
	Pattern         string         //
	VersionInfo     string         //
	FoundItems      []string       //
	PatternCompiled *regexp.Regexp //
}

// Directive
type Directive struct {
	DirectiveName string
	Flag          string
	Delimiter     string
	DirectiveStr  string
}

// Extras
type Extras struct {
	VendorProduct   string
	Version         string
	Info            string
	Hostname        string
	OperatingSystem string
	DeviceType      string
	CPE             string
}

// Target
type Target struct {
	Host    string
	Port    int
	Timeout int
}
