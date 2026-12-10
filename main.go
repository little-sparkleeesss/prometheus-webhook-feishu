package main

import (
	"context"
	"crypto/tls"
	"errors"
	"flag"
	"log"
	"log/slog"
	"net/http"
	"net/url"
	"os"
	"os/signal"
	"strconv"
	"strings"
	"syscall"
	"time"
)

const (
	defaultPort    = "5000"
	listenAddr     = "0.0.0.0"
	hookPathPrefix = "/open-apis/bot/v2/hook/"
	// shutdownTimeout covers the read timeout plus the Lark call timeout.
	shutdownTimeout = requestReadTimeout + larkRequestTimeout + 5*time.Second
)

type config struct {
	webhookURL string
	token      string
	port       string
	tls        *tlsSettings
}

var allowedWebhookHosts = map[string]struct{}{
	"open.feishu.cn":     {},
	"open.larksuite.com": {},
}

// webhookKey returns the secret portion of a Lark webhook URL, or "".
func webhookKey(raw string) string {
	parsed, err := url.Parse(raw)
	if err != nil {
		return ""
	}
	key := strings.TrimPrefix(parsed.Path, hookPathPrefix)
	if key == parsed.Path {
		return ""
	}
	return key
}

func validateWebhookURL(raw string) error {
	if raw == "" {
		return errors.New("FEISHU_WEBHOOK_URL is required")
	}
	parsed, err := url.Parse(raw)
	if err != nil {
		return errors.New("FEISHU_WEBHOOK_URL is not a valid URL")
	}
	if parsed.Scheme != "https" {
		return errors.New("FEISHU_WEBHOOK_URL must use https")
	}
	if parsed.User != nil {
		return errors.New("FEISHU_WEBHOOK_URL must not contain credentials")
	}
	if parsed.Port() != "" {
		return errors.New("FEISHU_WEBHOOK_URL must not contain a port")
	}
	if _, ok := allowedWebhookHosts[strings.ToLower(parsed.Hostname())]; !ok {
		return errors.New("FEISHU_WEBHOOK_URL host must be open.feishu.cn or open.larksuite.com")
	}
	if !strings.HasPrefix(parsed.Path, hookPathPrefix) || len(parsed.Path) == len(hookPathPrefix) {
		return errors.New("FEISHU_WEBHOOK_URL path must start with " + hookPathPrefix)
	}
	return nil
}

func loadConfig(getenv func(string) string) (config, error) {
	webhookURL := getenv("FEISHU_WEBHOOK_URL")
	if err := validateWebhookURL(webhookURL); err != nil {
		return config{}, err
	}
	token := getenv("WEBHOOK_TOKEN")
	if token == "" || token == "<no value>" {
		return config{}, errors.New("WEBHOOK_TOKEN is required")
	}
	port := getenv("PORT")
	if port == "" {
		port = defaultPort
	}
	portNumber, err := strconv.Atoi(port)
	if err != nil || portNumber < 1 || portNumber > 65535 {
		return config{}, errors.New("PORT must be an integer between 1 and 65535")
	}
	tlsSettings, err := loadTLSSettings(getenv)
	if err != nil {
		return config{}, err
	}
	return config{
		webhookURL: webhookURL,
		token:      token,
		port:       strconv.Itoa(portNumber),
		tls:        tlsSettings,
	}, nil
}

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
