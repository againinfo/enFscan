//go:build !web

package api

import (
	"net/http"

	"github.com/shadow1ng/fscan/web/ws"
)

// RegisterRoutes Web
func RegisterRoutes(mux *http.ServeMux, hub *ws.Hub) {
	// Web
}
