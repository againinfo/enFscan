package portfinger

import (
	"fmt"
	"strconv"
	"strings"
)

// ,
func (p *Probe) getDirectiveSyntax(data string) (directive Directive) {
	directive = Directive{}
	//
	blankIndex := strings.Index(data, " ")
	if blankIndex == -1 {
		return directive
	}

	//
	directiveName := data[:blankIndex]
	Flag := data[blankIndex+1 : blankIndex+2]
	delimiter := data[blankIndex+2 : blankIndex+3]
	directiveStr := data[blankIndex+3:]

	directive.DirectiveName = directiveName
	directive.Flag = Flag
	directive.Delimiter = delimiter
	directive.DirectiveStr = directiveStr

	return directive
}

func (p *Probe) parseProbeInfo(probeStr string) {
	//
	proto := probeStr[:4]
	other := probeStr[4:]

	//
	if proto != "TCP " && proto != "UDP " {
		errMsg := " TCP  UDP"
		panic(errMsg)
	}

	//
	if len(other) == 0 {
		errMsg := "nmap-service-probes - "
		panic(errMsg)
	}

	//
	directive := p.getDirectiveSyntax(other)

	//
	p.Name = directive.DirectiveName
	p.Data = strings.Split(directive.DirectiveStr, directive.Delimiter)[0]
	p.Protocol = strings.ToLower(strings.TrimSpace(proto))

}

func (p *Probe) fromString(data string) error {
	var err error

	//
	data = strings.TrimSpace(data)
	lines := strings.Split(data, "\n")
	if len(lines) == 0 {
		return fmt.Errorf("")
	}

	probeStr := lines[0]
	p.parseProbeInfo(probeStr)

	//
	var matchs []Match
	for _, line := range lines {
		switch {
		case strings.HasPrefix(line, "match "):
			match, matchErr := p.getMatch(line)
			if matchErr != nil {
				continue
			}
			matchs = append(matchs, match)

		case strings.HasPrefix(line, "softmatch "):
			softMatch, matchErr := p.getSoftMatch(line)
			if matchErr != nil {
				continue
			}
			matchs = append(matchs, softMatch)

		case strings.HasPrefix(line, "ports "):
			p.parsePorts(line)

		case strings.HasPrefix(line, "sslports "):
			p.parseSSLPorts(line)

		case strings.HasPrefix(line, "totalwaitms "):
			p.parseTotalWaitMS(line)

		case strings.HasPrefix(line, "tcpwrappedms "):
			p.parseTCPWrappedMS(line)

		case strings.HasPrefix(line, "rarity "):
			p.parseRarity(line)

		case strings.HasPrefix(line, "fallback "):
			p.parseFallback(line)
		}
	}
	p.Matchs = &matchs
	return err
}

func (p *Probe) parsePorts(data string) {
	p.Ports = data[len("ports")+1:]
}

// SSL
func (p *Probe) parseSSLPorts(data string) {
	p.SSLPorts = data[len("sslports")+1:]
}

func (p *Probe) parseTotalWaitMS(data string) {
	waitMS, err := strconv.Atoi(strings.TrimSpace(data[len("totalwaitms")+1:]))
	if err != nil {
		return
	}
	p.TotalWaitMS = waitMS
}

// TCP
func (p *Probe) parseTCPWrappedMS(data string) {
	wrappedMS, err := strconv.Atoi(strings.TrimSpace(data[len("tcpwrappedms")+1:]))
	if err != nil {
		return
	}
	p.TCPWrappedMS = wrappedMS
}

func (p *Probe) parseRarity(data string) {
	rarity, err := strconv.Atoi(strings.TrimSpace(data[len("rarity")+1:]))
	if err != nil {
		return
	}
	p.Rarity = rarity
}

func (p *Probe) parseFallback(data string) {
	p.Fallback = data[len("fallback")+1:]
}

func (v *VScan) parseProbesFromContent(content string) {
	var probes []Probe
	var lines []string

	//
	linesTemp := strings.Split(content, "\n")
	for _, lineTemp := range linesTemp {
		lineTemp = strings.TrimSpace(lineTemp)
		if lineTemp == "" || strings.HasPrefix(lineTemp, "#") {
			continue
		}
		lines = append(lines, lineTemp)
	}

	//
	if len(lines) == 0 {
		errMsg := "nmap-service-probes: "
		panic(errMsg)
	}

	// Exclude
	excludeCount := 0
	for _, line := range lines {
		if strings.HasPrefix(line, "Exclude ") {
			excludeCount++
		}
		if excludeCount > 1 {
			errMsg := "nmap-service-probesExclude"
			panic(errMsg)
		}
	}

	//
	firstLine := lines[0]
	if !strings.HasPrefix(firstLine, "Exclude ") && !strings.HasPrefix(firstLine, "Probe ") {
		errMsg := ": \"Probe \"\"Exclude \""
		panic(errMsg)
	}

	// Exclude
	if excludeCount == 1 {
		v.Exclude = firstLine[len("Exclude")+1:]
		lines = lines[1:]
	}

	//
	content = "\n" + strings.Join(lines, "\n")
	probeParts := strings.Split(content, "\nProbe")[1:]

	//
	for _, probePart := range probeParts {
		probe := Probe{}
		if err := probe.fromString(probePart); err != nil {
			continue
		}
		probes = append(probes, probe)
	}

	v.AllProbes = probes
}

func (v *VScan) parseProbesToMapKName() {
	v.ProbesMapKName = map[string]Probe{}
	for _, probe := range v.AllProbes {
		v.ProbesMapKName[probe.Name] = probe
	}
}

// SetusedProbes
func (v *VScan) SetusedProbes() {
	for _, probe := range v.AllProbes {
		if strings.ToLower(probe.Protocol) == "tcp" {
			if probe.Name == "SSLSessionReq" {
				continue
			}

			v.Probes = append(v.Probes, probe)
			// TLS
			if probe.Name == "TLSSessionReq" {
				sslProbe := v.ProbesMapKName["SSLSessionReq"]
				v.Probes = append(v.Probes, sslProbe)
			}
		} else {
			v.UDPProbes = append(v.UDPProbes, probe)
		}
	}

}
