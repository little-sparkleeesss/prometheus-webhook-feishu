package main

import (
	"context"
	"crypto/tls"
	"errors"
	"flag"
	"log"
	"log/slog"
	"net/http"
	"os"
	"os/signal"
	"strings"
	"syscall"
	"time"
)

const (
	listenAddr = "0.0.0.0"
	// shutdownTimeout covers the read timeout plus the Lark call timeout.
	shutdownTimeout = requestReadTimeout + larkRequestTimeout + 5*time.Second
)

type slogErrorWriter struct {
	logger *slog.Logger
}

func (w slogErrorWriter) Write(p []byte) (int, error) {
	message := strings.TrimSpace(string(p))
	if message != "" {
		w.logger.Warn("http server error", "event", "server_error", "detail", truncateRunes(message, maxTLSLogRunes))
	}
	return len(p), nil
}

func main() {
	selfTest := flag.Bool("self-test", false, "send one test alert through the local webhook and exit")
	flag.Parse()
	if *selfTest {
		os.Exit(runSelfTest(os.Getenv, os.Stdout, defaultSelfTestClient()))
	}

	logger := slog.New(slog.NewJSONHandler(os.Stdout, nil))

	cfg, err := loadConfig(os.Getenv)
	if err != nil {
		logger.Error("invalid configuration", "event", "startup_failed", "reason", err.Error())
		os.Exit(1)
	}
	tlsRuntime, err := buildTLSRuntime(cfg.tls, logger)
	if err != nil {
		logger.Error("invalid TLS configuration", "event", "startup_failed", "reason", err.Error())
		os.Exit(1)
	}
	var clientAuthState *clientAuth
	var serverTLS *tls.Config
	if tlsRuntime != nil {
		clientAuthState = tlsRuntime.auth
		serverTLS = tlsRuntime.config
	}
	var readiness func() error
	if clientAuthState != nil {
		readiness = clientAuthState.readiness
	}

	server := &http.Server{
		Addr:              listenAddr + ":" + cfg.port,
		Handler:           newHandlerWithAuth(cfg, newLarkClient(cfg.webhookURL, defaultHTTPClient()), logger, clientAuthState, readiness),
		TLSConfig:         serverTLS,
		ReadHeaderTimeout: 5 * time.Second,
		ReadTimeout:       requestReadTimeout,
		WriteTimeout:      20 * time.Second,
		IdleTimeout:       60 * time.Second,
		MaxHeaderBytes:    16 << 10,
		ErrorLog:          log.New(slogErrorWriter{logger: logger}, "", 0),
	}

	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()

	startupAttrs := []any{"event", "startup", "port", cfg.port, "auth_enabled", cfg.token != ""}
	if tlsRuntime == nil {
		startupAttrs = append(startupAttrs, "tls_enabled", false)
		logger.Warn("serving plaintext HTTP; set TLS_CERT_FILE and TLS_KEY_FILE to enable TLS", "event", "plaintext_listener")
	} else {
		startupAttrs = append(startupAttrs,
			"tls_enabled", true,
			"tls_min_version", tls.VersionName(tlsRuntime.config.MinVersion),
			"mtls", tlsRuntime.auth != nil,
			"cert_not_after", tlsRuntime.certNotAfter.UTC().Format(time.RFC3339),
		)
		if tlsRuntime.crlIssuers > 0 {
			startupAttrs = append(startupAttrs, "crl_issuers", tlsRuntime.crlIssuers)
		}
		if !tlsRuntime.crlNextUpdate.IsZero() {
			startupAttrs = append(startupAttrs, "crl_next_update", tlsRuntime.crlNextUpdate.UTC().Format(time.RFC3339))
		}
	}

	serveErr := make(chan error, 1)
	go func() {
		logger.Info("server started", startupAttrs...)
		if tlsRuntime != nil {
			serveErr <- server.ListenAndServeTLS("", "")
			return
		}
		serveErr <- server.ListenAndServe()
	}()

	select {
	case <-ctx.Done():
		logger.Info("shutdown requested", "event", "shutdown")
	case err := <-serveErr:
		if !errors.Is(err, http.ErrServerClosed) {
			logger.Error("server error", "event", "server_failed", "error", err.Error())
			os.Exit(1)
		}
	}

	shutdownCtx, cancel := context.WithTimeout(context.Background(), shutdownTimeout)
	defer cancel()
	if err := server.Shutdown(shutdownCtx); err != nil {
		logger.Error("graceful shutdown failed", "event", "shutdown_failed", "error", err.Error())
		os.Exit(1)
	}
	logger.Info("server stopped", "event", "shutdown_complete")
}
