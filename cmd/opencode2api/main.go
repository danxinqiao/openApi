// Command opencode2api starts the API gateway and its management interface.
package main

import (
	"context"
	"flag"
	"log/slog"
	"net/http"
	"os"
	"os/signal"
	"strings"
	"syscall"
	"time"

	adminui "opencode2api/internal/admin"
	"opencode2api/internal/buildinfo"
	"opencode2api/internal/config"
	"opencode2api/internal/gateway"
	"opencode2api/internal/telemetry"
)

// version remains the linker injection point used by release builds.
var version = "dev"

// main loads the configuration, starts the gateway runtime and its single
// API/WebUI server, and shuts it down on SIGINT or SIGTERM.
func main() {
	buildinfo.Version = version
	configPath := flag.String("config", "config.json", "path to config.json")
	listen := flag.String("listen", "", "override the configured API listen address")
	webListen := flag.String("web-listen", "", "deprecated: the WebUI shares the API listen address")
	flag.Parse()

	cfg, err := config.Load(*configPath)
	if err != nil {
		// No validated configuration exists to seed the redactor yet. Parse
		// errors can quote credential-bearing input, so keep this log generic.
		slog.Error("configuration could not be loaded; check JSON, required fields, and file permissions")
		os.Exit(1)
	}
	if *listen != "" {
		cfg.Listen = *listen
	}
	if *webListen != "" {
		cfg.WebUI.Listen = *webListen
	}
	// This fork serves the inference API and the management WebUI on one
	// listener. The WebUI always shares the API address, so webui.listen and
	// -web-listen are accepted for compatibility but no longer create a second
	// server.
	if cfg.WebUI.Enabled {
		cfg.WebUI.Listen = cfg.Listen
	}

	ctx, cancel := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer cancel()
	level := new(slog.LevelVar)
	telemetry.SetLogLevel(level, cfg.Logging.Level)
	hub := telemetry.LogHub(cfg.Logging.RingSize)
	redactor := config.SecretRedactor()
	redactor.Replace(cfg)
	logFile := telemetry.NewLogFile()
	defer logFile.Close()
	logger, logWriter := telemetry.StructuredLogger(level, hub, redactor, logFile)
	defer logWriter.Close()
	if err := logFile.Apply(cfg.LogFilePath(*configPath)); err != nil {
		logger.Warn("log file path could not be applied; console logging continues", "component", "logging", "event", "log_file_open_failed", "error", err)
	}
	monitor := telemetry.Monitor()
	manager, err := gateway.RuntimeManager(ctx, *configPath, cfg, logger, monitor, hub, redactor, level, logFile)
	if err != nil {
		logger.Error("failed to initialize runtime", "component", "runtime", "event", "runtime_initialization_failed", "error", err)
		_ = logWriter.Close()
		os.Exit(1)
	}
	defer manager.Shutdown()

	handler := manager.Handler()
	component := "api"
	if cfg.WebUI.Enabled {
		admin := adminui.New(manager, monitor, hub, logger)
		handler = combineHandlers(handler, admin.Handler())
		component = "api+webui"
	}
	apiServer := &http.Server{
		Addr: cfg.Listen, Handler: handler, ReadHeaderTimeout: 15 * time.Second, IdleTimeout: 120 * time.Second,
	}
	servers := []*http.Server{apiServer}
	go serveHTTP(cancel, logger, apiServer, component)

	<-ctx.Done()
	shutdownCtx, shutdownCancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer shutdownCancel()
	for _, server := range servers {
		if err := server.Shutdown(shutdownCtx); err != nil {
			logger.Error("graceful shutdown failed", "component", "server", "event", "shutdown_failed", "address", server.Addr, "error", err)
		}
	}
}

// combineHandlers serves the inference API on /v1 and /healthz and the
// management WebUI on every other path, so both share one listener.
func combineHandlers(api, web http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/healthz" || strings.HasPrefix(r.URL.Path, "/v1/") {
			api.ServeHTTP(w, r)
			return
		}
		web.ServeHTTP(w, r)
	})
}

// serveHTTP serves server until it is shut down. An unexpected stop is logged
// and cancels the root context, which begins the shutdown of every server.
func serveHTTP(cancel context.CancelFunc, logger *slog.Logger, server *http.Server, component string) {
	logger.Info("server listening", "component", component, "event", "server_started", "address", server.Addr, "version", buildinfo.Version)
	if err := server.ListenAndServe(); err != nil && err != http.ErrServerClosed {
		logger.Error("server stopped unexpectedly", "component", component, "event", "server_failed", "address", server.Addr, "error", err)
		cancel()
	}
}
