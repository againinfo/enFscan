package portfinger

import (
	"sort"
	"strconv"
	"strings"
)

// PortInRange
// : "21,22,80,1000-2000,8080"
func PortInRange(port int, portsStr string) bool {
	if portsStr == "" {
		return false
	}

	parts := strings.Split(portsStr, ",")
	for _, part := range parts {
		part = strings.TrimSpace(part)
		if part == "" {
			continue
		}

		//  ( "1000-2000")
		if strings.Contains(part, "-") {
			rangeParts := strings.Split(part, "-")
			if len(rangeParts) == 2 {
				start, err1 := strconv.Atoi(strings.TrimSpace(rangeParts[0]))
				end, err2 := strconv.Atoi(strings.TrimSpace(rangeParts[1]))
				if err1 == nil && err2 == nil && port >= start && port <= end {
					return true
				}
			}
		} else {
			//
			p, err := strconv.Atoi(part)
			if err == nil && p == port {
				return true
			}
		}
	}
	return false
}

// GetProbesForPort
//
//	Probe.Ports  Rarity
func (v *VScan) GetProbesForPort(port int) []*Probe {
	var result []*Probe

	for i := range v.Probes {
		probe := &v.Probes[i]
		//  UDP
		if probe.Protocol == "udp" {
			continue
		}
		//  ports
		if PortInRange(port, probe.Ports) {
			result = append(result, probe)
		}
	}

	//  Rarity  (rarity )
	sort.Slice(result, func(i, j int) bool {
		// rarity  0  ()
		ri, rj := result[i].Rarity, result[j].Rarity
		if ri == 0 {
			ri = 10
		}
		if rj == 0 {
			rj = 10
		}
		return ri < rj
	})

	return result
}

// GetSSLProbesForPort  SSL
func (v *VScan) GetSSLProbesForPort(port int) []*Probe {
	var result []*Probe

	for i := range v.Probes {
		probe := &v.Probes[i]
		//  sslports
		if PortInRange(port, probe.SSLPorts) {
			result = append(result, probe)
		}
	}

	//  Rarity
	sort.Slice(result, func(i, j int) bool {
		ri, rj := result[i].Rarity, result[j].Rarity
		if ri == 0 {
			ri = 10
		}
		if rj == 0 {
			rj = 10
		}
		return ri < rj
	})

	return result
}

// GetAllProbesSortedByRarity  TCP  Rarity
func (v *VScan) GetAllProbesSortedByRarity() []*Probe {
	result := make([]*Probe, 0, len(v.Probes))

	for i := range v.Probes {
		probe := &v.Probes[i]
		if probe.Protocol != "udp" {
			result = append(result, probe)
		}
	}

	sort.Slice(result, func(i, j int) bool {
		ri, rj := result[i].Rarity, result[j].Rarity
		if ri == 0 {
			ri = 10
		}
		if rj == 0 {
			rj = 10
		}
		return ri < rj
	})

	return result
}

// FilterProbesByIntensity  intensity
// intensity  1-9 7
func FilterProbesByIntensity(probes []*Probe, intensity int) []*Probe {
	if intensity <= 0 {
		intensity = 7
	}
	if intensity > 9 {
		intensity = 9
	}

	var result []*Probe
	for _, probe := range probes {
		// rarity  0  1 ()
		rarity := probe.Rarity
		if rarity == 0 {
			rarity = 1
		}
		if rarity <= intensity {
			result = append(result, probe)
		}
	}
	return result
}
