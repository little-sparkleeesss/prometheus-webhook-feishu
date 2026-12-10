package main

import (
	"crypto/sha256"
	"crypto/subtle"
	"crypto/tls"
	"encoding/json"
	"errors"
	"io"
	"log/slog"
	"net/http"
	"strings"
	"time"
)

const (
	maxBodyBytes          = 1 << 20
	maxConcurrentRequests = 10
	requestReadTimeout    = 10 * time.Second
	maxClusterLogRunes    = 128
	maxStatusLogRunes     = 64
	authorizationScheme   = "Bearer "
	webhookPath           = "/webhook"
	healthPath            = "/healthz"
	readyPath             = "/readyz"
)

type handler struct {
	cfg    config
	lark   *larkClient
	logger *slog.Logger
	sem    chan struct{}
	auth   *clientAuth
	ready  func() error
}

func newHandler(cfg config, lark *larkClient, logger *slog.Logger) *handler {
	return newHandlerWithAuth(cfg, lark, logger, nil, nil)
}

func newHandlerWithAuth(cfg config, lark *larkClient, logger *slog.Logger, auth *clientAuth, ready func() error) *handler {
	return &handler{
		cfg:    cfg,
		lark:   lark,
		logger: logger,
		sem:    make(chan struct{}, maxConcurrentRequests),
		auth:   auth,
		ready:  ready,
	}
}

func (h *handler) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	switch r.URL.Path {
	case healthPath:
		h.handleHealthz(w, r)
		return
	case readyPath:
		h.handleReadyz(w, r)
		return
	}

	// Probe endpoints are the only paths reachable without a client certificate.
	if err := h.auth.authorizeRequest(r); err != nil {
		status, message, reason := clientAuthRejection(err)
		h.reject(w, status, message, reason)
		return
	}

	switch r.URL.Path {
	case webhookPath:
		h.handleWebhook(w, r)
	default:
		http.NotFound(w, r)
	}
}

func (h *handler) handleWebhook(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		w.Header().Set("Allow", http.MethodPost)
		h.reject(w, http.StatusMethodNotAllowed, "method not allowed", "method_not_allowed")
		return
	}
	if r.ContentLength < 0 {
		h.reject(w, http.StatusBadRequest, "content-length is required", "missing_content_length")
		return
	}
	if r.ContentLength > maxBodyBytes {
		h.reject(w, http.StatusRequestEntityTooLarge, "request body too large", "body_too_large")
		return
	}
	if !h.authorized(r) {
		h.reject(w, http.StatusUnauthorized, "unauthorized", "unauthorized")
		return
	}

	select {
	case h.sem <- struct{}{}:
		defer func() { <-h.sem }()
	default:
		h.reject(w, http.StatusServiceUnavailable, "too many concurrent requests", "concurrency_limit")
		return
	}

	// Enforce a per-request read deadline in addition to the server defaults.
	_ = http.NewResponseController(w).SetReadDeadline(time.Now().Add(requestReadTimeout))

	body, err := io.ReadAll(http.MaxBytesReader(w, r.Body, maxBodyBytes))
	if err != nil {
		var maxErr *http.MaxBytesError
		if errors.As(err, &maxErr) {
			h.reject(w, http.StatusRequestEntityTooLarge, "request body too large", "body_too_large")
			return
		}
		h.reject(w, http.StatusBadRequest, "failed to read request body", "body_read_error")
		return
	}

	var payload alertmanagerPayload
	if err := json.Unmarshal(body, &payload); err != nil {
		h.reject(w, http.StatusBadRequest, "invalid JSON payload", "invalid_json")
		return
	}
	if err := payload.validate(); err != nil {
		h.reject(w, http.StatusBadRequest, "invalid payload: "+err.Error(), "invalid_payload")
		return
	}

	started := time.Now()
	sendErr := h.lark.send(r.Context(), buildCardMessage(payload))
	elapsed := time.Since(started)

	attrs := []any{
		"event", "webhook_processed",
		"alerts", payload.totalAlerts(),
		"status", truncateRunes(payload.Status, maxStatusLogRunes),
		"cluster", logCluster(payload),
		"duration_ms", elapsed.Milliseconds(),
	}
	attrs = append(attrs, tlsLogAttrs(r)...)
	if sendErr != nil {
		var larkErr *larkError
		if errors.As(sendErr, &larkErr) {
			attrs = append(attrs,
				"lark_code", larkErr.code,
				"http_status", larkErr.httpStatus,
				"error_kind", larkErr.kind,
			)
			if larkErr.msg != "" {
				attrs = append(attrs, "lark_msg", truncateRunes(h.redactLarkMessage(larkErr.msg), maxLarkMessageLogSize))
			}
		}
		h.logger.Error("failed to forward alert", attrs...)
		writeJSON(w, http.StatusBadGateway, map[string]string{"error": "failed to send notification"})
		return
	}

	h.logger.Info("alert forwarded", attrs...)
	writeJSON(w, http.StatusOK, map[string]string{"status": "ok"})
}

func (h *handler) handleHealthz(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		w.Header().Set("Allow", http.MethodGet)
		writeError(w, http.StatusMethodNotAllowed, "method not allowed")
		return
	}
	if err := validateWebhookURL(h.cfg.webhookURL); err != nil {
		writeError(w, http.StatusInternalServerError, "invalid configuration")
		return
	}
	writeJSON(w, http.StatusOK, map[string]string{"status": "ok"})
}

// handleReadyz reports whether revocation material is usable. Only a fixed
// reason is exposed.
func (h *handler) handleReadyz(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		w.Header().Set("Allow", http.MethodGet)
		writeError(w, http.StatusMethodNotAllowed, "method not allowed")
		return
	}
	if err := validateWebhookURL(h.cfg.webhookURL); err != nil {
		writeError(w, http.StatusInternalServerError, "invalid configuration")
		return
	}
	if h.ready != nil {
		if err := h.ready(); err != nil {
			writeJSON(w, http.StatusServiceUnavailable, map[string]string{
				"status": "not ready",
				"reason": "client_cert_revocation_unavailable",
			})
			return
		}
	}
	writeJSON(w, http.StatusOK, map[string]string{"status": "ok"})
}

func (h *handler) reject(w http.ResponseWriter, status int, message, reason string) {
	h.logger.Warn("webhook rejected", "event", "webhook_rejected", "reason", reason)
	writeError(w, status, message)
}

func (h *handler) authorized(r *http.Request) bool {
	if h.cfg.token == "" {
		return false
	}
	header := r.Header.Get("Authorization")
	if !strings.HasPrefix(header, authorizationScheme) {
		return false
	}
	provided := strings.TrimPrefix(header, authorizationScheme)
	return secureEqual(provided, h.cfg.token)
}

// secureEqual compares two strings in constant time, regardless of length.
func secureEqual(a, b string) bool {
	left := sha256.Sum256([]byte(a))
	right := sha256.Sum256([]byte(b))
	return subtle.ConstantTimeCompare(left[:], right[:]) == 1
}

// redactLarkMessage redacts the whole message if it contains a local secret.
func (h *handler) redactLarkMessage(msg string) string {
	for _, secret := range []string{h.cfg.webhookURL, h.cfg.token, webhookKey(h.cfg.webhookURL)} {
		if secret != "" && strings.Contains(msg, secret) {
			return "[redacted]"
		}
	}
	return msg
}

func logCluster(p alertmanagerPayload) string {
	value := cleanValue(p.CommonLabels["cluster"])
	if value == "" && len(p.Alerts) > 0 {
		value = cleanValue(p.Alerts[0].Labels["cluster"])
	}
	if value == "" {
		return "-"
	}
	return truncateRunes(value, maxClusterLogRunes)
}

func clientAuthRejection(err error) (int, string, string) {
	switch {
	case errors.Is(err, errClientCertRequired):
		return http.StatusUnauthorized, "unauthorized", "client_cert_required"
	case errors.Is(err, errClientCertRevoked):
		return http.StatusForbidden, "forbidden", "client_cert_revoked"
	case errors.Is(err, errCRLExpired), errors.Is(err, errCRLUnavailable):
		return http.StatusServiceUnavailable, "client certificate revocation check unavailable", "client_cert_revocation_unavailable"
	default:
		return http.StatusForbidden, "forbidden", "client_cert_invalid"
	}
}

func tlsLogAttrs(r *http.Request) []any {
	if r.TLS == nil {
		return nil
	}
	attrs := []any{
		"tls_version", tls.VersionName(r.TLS.Version),
		"tls_cipher", tls.CipherSuiteName(r.TLS.CipherSuite),
		"tls_curve", r.TLS.CurveID.String(),
	}
	if len(r.TLS.VerifiedChains) > 0 && len(r.TLS.VerifiedChains[0]) > 0 {
		leaf := r.TLS.VerifiedChains[0][0]
		if leaf.SerialNumber != nil {
			attrs = append(attrs, "client_serial", leaf.SerialNumber.Text(16))
		}
		if cn := cleanValue(leaf.Subject.CommonName); cn != "" {
			attrs = append(attrs, "client_cn", truncateRunes(cn, maxClusterLogRunes))
		}
	}
	return attrs
}

func writeJSON(w http.ResponseWriter, status int, body any) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(body)
}

func writeError(w http.ResponseWriter, status int, message string) {
	writeJSON(w, status, map[string]string{"error": message})
}
