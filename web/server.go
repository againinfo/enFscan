//go:build web

package web

import (
	"context"
	"embed"
	"fmt"
	"io/fs"
	"net/http"
	"os"
	"os/signal"
	"syscall"
	"time"

	"github.com/shadow1ng/fscan/common"
	"github.com/shadow1ng/fscan/common/i18n"
	"github.com/shadow1ng/fscan/web/api"
	"github.com/shadow1ng/fscan/web/ws"
)

//go:embed dist/*
var distFS embed.FS

// StartServer Web
func StartServer(port int) error {
	// WebSocket Hub
	hub := ws.NewHub()
	go hub.Run()

	//
	mux := http.NewServeMux()

	// API
	api.RegisterRoutes(mux, hub)

	// WebSocket
	mux.HandleFunc("/ws", func(w http.ResponseWriter, r *http.Request) {
		ws.ServeWs(hub, w, r)
	})

	//
	distContent, err := fs.Sub(distFS, "dist")
	if err != nil {
		return fmt.Errorf("failed to get dist fs: %w", err)
	}
	fileServer := http.FileServer(http.FS(distContent))

	// SPA fallback: API/WSindex.html
	mux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
		//
		path := r.URL.Path
		if path == "/" {
			path = "/index.html"
		}

		//
		f, err := distContent.Open(path[1:]) // /
		if err != nil {
			// index.htmlSPA
			r.URL.Path = "/"
			fileServer.ServeHTTP(w, r)
			return
		}
		f.Close()

		//
		fileServer.ServeHTTP(w, r)
	})

	//
	addr := fmt.Sprintf(":%d", port)
	server := &http.Server{
		Addr:         addr,
		Handler:      corsMiddleware(mux),
		ReadTimeout:  30 * time.Second,
		WriteTimeout: 30 * time.Second,
		IdleTimeout:  60 * time.Second,
	}

	//
	done := make(chan bool)
	quit := make(chan os.Signal, 1)
	signal.Notify(quit, syscall.SIGINT, syscall.SIGTERM)

	go func() {
		<-quit
		common.LogInfo(i18n.GetText("web_shutting_down"))

		ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cancel()

		if err := server.Shutdown(ctx); err != nil {
			common.LogError(fmt.Sprintf("Server shutdown error: %v", err))
		}
		close(done)
	}()

	//
	common.LogSuccess(i18n.Tr("web_server_started", port))
	fmt.Printf("    http://localhost:%d\n", port)

	if err := server.ListenAndServe(); err != nil && err != http.ErrServerClosed {
		return fmt.Errorf("server error: %w", err)
	}

	<-done
	return nil
}

// corsMiddleware CORS
func corsMiddleware(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Access-Control-Allow-Origin", "*")
		w.Header().Set("Access-Control-Allow-Methods", "GET, POST, PUT, DELETE, OPTIONS")
		w.Header().Set("Access-Control-Allow-Headers", "Content-Type, Authorization")

		if r.Method == "OPTIONS" {
			w.WriteHeader(http.StatusOK)
			return
		}

		next.ServeHTTP(w, r)
	})
}
