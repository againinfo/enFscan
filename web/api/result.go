//go:build web

package api

import (
	"encoding/csv"
	"encoding/json"
	"fmt"
	"net/http"
	"strings"
	"sync"
	"time"
)

// ResultItem
type ResultItem struct {
	ID      int64       `json:"id"`
	Time    time.Time   `json:"time"`
	Type    string      `json:"type"` // host, port, service, vuln
	Target  string      `json:"target"`
	Status  string      `json:"status"`
	Details interface{} `json:"details,omitempty"`
}

// ResultStore
type ResultStore struct {
	mu      sync.RWMutex
	items   []ResultItem
	counter int64
	stats   ScanStats
	//
	seen map[string]bool
	// service  target
	serviceIndex map[string]int
}

var globalResultStore = &ResultStore{
	items:        make([]ResultItem, 0),
	seen:         make(map[string]bool),
	serviceIndex: make(map[string]int),
}

// Add nil
func (s *ResultStore) Add(result interface{}) *ResultItem {
	s.mu.Lock()
	defer s.mu.Unlock()

	item := ResultItem{
		Time:    time.Now(),
		Details: result,
	}

	//
	if m, ok := result.(map[string]interface{}); ok {
		if t, ok := m["type"].(string); ok {
			item.Type = strings.ToLower(t) //
		}
		if target, ok := m["target"].(string); ok {
			item.Target = target
		}
		if status, ok := m["status"].(string); ok {
			item.Status = status
		}
		// details
		if details, ok := m["details"].(map[string]interface{}); ok {
			item.Details = details
			//  target:port
			if port, ok := details["port"]; ok {
				if item.Target != "" && !strings.Contains(item.Target, ":") {
					item.Target = fmt.Sprintf("%s:%v", item.Target, port)
				}
			}
			// status
			item.Status = buildStatusFromDetails(item.Type, item.Status, details)
		}
	}

	//
	key := fmt.Sprintf("%s|%s|%s", item.Type, item.Target, item.Status)
	if s.seen[key] {
		return nil //
	}

	// service/port  target
	if item.Type == "service" || item.Type == "port" {
		indexKey := item.Type + "|" + item.Target
		if idx, exists := s.serviceIndex[indexKey]; exists {
			oldStatus := s.items[idx].Status
			//
			if (oldStatus == "identified" || oldStatus == "open" || oldStatus == "") &&
				item.Status != "identified" && item.Status != "open" && item.Status != "" {
				s.items[idx].Status = item.Status
				s.items[idx].Details = item.Details
				s.items[idx].Time = item.Time
				s.seen[key] = true
				return &s.items[idx]
			}
			//
			return nil
		}
		//
		s.serviceIndex[indexKey] = len(s.items)
	}

	s.seen[key] = true

	//
	switch item.Type {
	case "host":
		s.stats.HostsScanned++
	case "port":
		s.stats.PortsScanned++
	case "service":
		s.stats.ServicesFound++
	case "vuln":
		s.stats.VulnsFound++
	}

	s.counter++
	item.ID = s.counter
	s.items = append(s.items, item)
	return &item
}

// List
func (s *ResultStore) List() []ResultItem {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return append([]ResultItem{}, s.items...)
}

// Stats
func (s *ResultStore) Stats() ScanStats {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return s.stats
}

// Clear
func (s *ResultStore) Clear() {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.items = make([]ResultItem, 0)
	s.counter = 0
	s.stats = ScanStats{}
	s.seen = make(map[string]bool)
	s.serviceIndex = make(map[string]int)
}

// ResultHandler
type ResultHandler struct {
	store *ResultStore
}

// NewResultHandler
func NewResultHandler() *ResultHandler {
	return &ResultHandler{
		store: globalResultStore,
	}
}

// List
func (h *ResultHandler) List(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		http.Error(w, "Method not allowed", http.StatusMethodNotAllowed)
		return
	}

	//
	typeFilter := r.URL.Query().Get("type")
	items := h.store.List()

	if typeFilter != "" {
		filtered := make([]ResultItem, 0)
		for _, item := range items {
			if item.Type == typeFilter {
				filtered = append(filtered, item)
			}
		}
		items = filtered
	}

	writeJSON(w, http.StatusOK, map[string]interface{}{
		"items": items,
		"total": len(items),
		"stats": h.store.Stats(),
	})
}

// ExportOutput CLI
type ExportOutput struct {
	ScanTime time.Time     `json:"scan_time"`
	Summary  ExportSummary `json:"summary"`
	Hosts    []ResultItem  `json:"hosts,omitempty"`
	Ports    []ResultItem  `json:"ports,omitempty"`
	Services []ResultItem  `json:"services,omitempty"`
	Vulns    []ResultItem  `json:"vulns,omitempty"`
}

// ExportSummary
type ExportSummary struct {
	TotalHosts    int `json:"total_hosts"`
	TotalPorts    int `json:"total_ports"`
	TotalServices int `json:"total_services"`
	TotalVulns    int `json:"total_vulns"`
}

// Export CLI
func (h *ResultHandler) Export(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		http.Error(w, "Method not allowed", http.StatusMethodNotAllowed)
		return
	}

	format := r.URL.Query().Get("format")
	if format == "" {
		format = "json"
	}

	items := h.store.List()

	//
	var hosts, ports, services, vulns []ResultItem
	for _, item := range items {
		switch item.Type {
		case "host":
			hosts = append(hosts, item)
		case "port":
			ports = append(ports, item)
		case "service":
			services = append(services, item)
		case "vuln":
			vulns = append(vulns, item)
		}
	}

	switch format {
	case "json":
		w.Header().Set("Content-Type", "application/json")
		w.Header().Set("Content-Disposition", "attachment; filename=fscan_results.json")

		output := ExportOutput{
			ScanTime: time.Now(),
			Summary: ExportSummary{
				TotalHosts:    len(hosts),
				TotalPorts:    len(ports),
				TotalServices: len(services),
				TotalVulns:    len(vulns),
			},
			Hosts:    hosts,
			Ports:    ports,
			Services: services,
			Vulns:    vulns,
		}
		json.NewEncoder(w).Encode(output)

	case "csv":
		w.Header().Set("Content-Type", "text/csv")
		w.Header().Set("Content-Disposition", "attachment; filename=fscan_results.csv")
		writer := csv.NewWriter(w)

		// Hosts section
		if len(hosts) > 0 {
			writer.Write([]string{"# Hosts"})
			writer.Write([]string{"Target"})
			for _, item := range hosts {
				writer.Write([]string{item.Target})
			}
			writer.Write([]string{})
		}

		// Ports section
		if len(ports) > 0 {
			writer.Write([]string{"# Ports"})
			writer.Write([]string{"Target", "Port", "Status"})
			for _, item := range ports {
				port := extractPort(item.Target)
				target := extractHost(item.Target)
				writer.Write([]string{target, port, "open"})
			}
			writer.Write([]string{})
		}

		// Services section
		if len(services) > 0 {
			writer.Write([]string{"# Services"})
			writer.Write([]string{"Target", "Service", "Version", "Banner"})
			for _, item := range services {
				service, version, banner := extractServiceInfo(item.Details)
				writer.Write([]string{item.Target, service, version, banner})
			}
			writer.Write([]string{})
		}

		// Vulns section
		if len(vulns) > 0 {
			writer.Write([]string{"# Vulns"})
			writer.Write([]string{"Target", "Type", "Details"})
			for _, item := range vulns {
				vulnType := extractVulnType(item.Details)
				writer.Write([]string{item.Target, vulnType, item.Status})
			}
			writer.Write([]string{})
		}

		writer.Flush()

	default:
		http.Error(w, "Unsupported format", http.StatusBadRequest)
	}
}

// extractPort  "ip:port"
func extractPort(target string) string {
	if idx := strings.LastIndex(target, ":"); idx != -1 {
		return target[idx+1:]
	}
	return ""
}

// extractHost  "ip:port"
func extractHost(target string) string {
	if idx := strings.LastIndex(target, ":"); idx != -1 {
		return target[:idx]
	}
	return target
}

// extractServiceInfo  details
func extractServiceInfo(details interface{}) (service, version, banner string) {
	if m, ok := details.(map[string]interface{}); ok {
		if s, ok := m["service"].(string); ok {
			service = s
		}
		if s, ok := m["name"].(string); ok && service == "" {
			service = s
		}
		if v, ok := m["version"].(string); ok {
			version = v
		}
		if b, ok := m["banner"].(string); ok {
			banner = escapeControlChars(b)
			if len(banner) > 100 {
				banner = banner[:100] + "..."
			}
		}
	}
	return
}

// extractVulnType  details
func extractVulnType(details interface{}) string {
	if m, ok := details.(map[string]interface{}); ok {
		if t, ok := m["type"].(string); ok {
			return t
		}
	}
	return ""
}

// escapeControlChars
func escapeControlChars(s string) string {
	replacer := strings.NewReplacer(
		"\r\n", "\\r\\n",
		"\n", "\\n",
		"\r", "\\r",
		"\t", "\\t",
	)
	return replacer.Replace(s)
}

// Clear
func (h *ResultHandler) Clear(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "Method not allowed", http.StatusMethodNotAllowed)
		return
	}

	h.store.Clear()
	writeJSON(w, http.StatusOK, map[string]string{
		"status": "cleared",
	})
}

// buildStatusFromDetails detailsstatus
func buildStatusFromDetails(resultType, originalStatus string, details map[string]interface{}) string {
	var parts []string

	switch resultType {
	case "port":
		return "open"

	case "service":
		//
		if name, ok := details["name"].(string); ok && name != "" {
			parts = append(parts, name)
		}
		//
		if version, ok := details["version"].(string); ok && version != "" {
			parts = append(parts, version)
		}
		//
		if product, ok := details["product"].(string); ok && product != "" {
			parts = append(parts, product)
		}
		//
		if os, ok := details["os"].(string); ok && os != "" {
			parts = append(parts, os)
		}
		if len(parts) > 0 {
			return strings.Join(parts, " | ")
		}

	case "vuln":
		//
		return normalizeVulnStatus(originalStatus, details)

	case "host":
		return "alive"
	}

	return originalStatus
}

// normalizeVulnStatus
func normalizeVulnStatus(status string, details map[string]interface{}) string {
	//
	vulnTranslations := map[string]string{
		"weak_credential": "",
		"unauthorized":    "",
		"unauth":          "",
		"anonymous":       "",
		"CVE":             "",
	}

	//  "weak_credential: user:pass"
	if strings.HasPrefix(status, "weak_credential:") {
		cred := strings.TrimPrefix(status, "weak_credential:")
		cred = strings.TrimSpace(cred)
		return fmt.Sprintf(": %s", cred)
	}

	//
	for eng, chn := range vulnTranslations {
		if strings.Contains(strings.ToLower(status), strings.ToLower(eng)) {
			//
			if strings.Contains(status, chn) {
				return status
			}
			//
			return strings.Replace(status, eng, chn, 1)
		}
	}

	return status
}
