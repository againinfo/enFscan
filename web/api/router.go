//go:build web

package api

import (
	"net/http"

	"github.com/shadow1ng/fscan/web/ws"
)

// RegisterRoutes API
func RegisterRoutes(mux *http.ServeMux, hub *ws.Hub) {
	//
	scanHandler := NewScanHandler(hub)
	mux.HandleFunc("/api/scan/start", scanHandler.Start)
	mux.HandleFunc("/api/scan/stop", scanHandler.Stop)
	mux.HandleFunc("/api/scan/status", scanHandler.Status)

	//
	resultHandler := NewResultHandler()
	mux.HandleFunc("/api/results", resultHandler.List)
	mux.HandleFunc("/api/results/export", resultHandler.Export)
	mux.HandleFunc("/api/results/clear", resultHandler.Clear)

	//
	configHandler := NewConfigHandler()
	mux.HandleFunc("/api/config/presets", configHandler.Presets)
	mux.HandleFunc("/api/config/plugins", configHandler.Plugins)

	//
	mux.HandleFunc("/api/system/info", systemInfo)
	mux.HandleFunc("/api/health", healthCheck)
}

// healthCheck
func healthCheck(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Content-Type", "application/json")
	w.Write([]byte(`{"status":"ok"}`))
}

// systemInfo
func systemInfo(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Content-Type", "application/json")
	w.Write([]byte(`{"version":"2.1.1","build":"web"}`))
}
