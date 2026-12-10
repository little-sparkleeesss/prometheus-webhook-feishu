package main

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"io"
	"net"
	"net/http"
	"os"
	"os/exec"
	"runtime"
	"strings"
	"sync/atomic"
	"syscall"
	"testing"
	"time"
)

func testWebhookConfig() config {
	return config{webhookURL: validWebhookURL, token: testToken, port: "5000"}
}

func buildTestTLSRuntime(t *testing.T, settings *tlsSettings) *tlsRuntime {
	t.Helper()
	runtime, err := buildTLSRuntime(settings, discardLogger())
	if err != nil {
		t.Fatalf("buildTLSRuntime: %v", err)
	}
	if runtime == nil {
		t.Fatal("buildTLSRuntime returned nil")
	}
	return runtime
}

func startTestTLSServer(t *testing.T, cfg config, runtime *tlsRuntime) (string, string) {
	t.Helper()
	lark := newLarkOKServer(t)
	var ready func() error
	if runtime.auth != nil {
		ready = runtime.auth.readiness
	}
	handler := newHandlerWithAuth(cfg, newLarkClient(lark.URL, defaultHTTPClient()), discardLogger(), runtime.auth, ready)
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	server := &http.Server{
		Handler:           handler,
		TLSConfig:         runtime.config,
		ReadHeaderTimeout: 5 * time.Second,
		IdleTimeout:       60 * time.Second,
	}
	go func() {
		_ = server.ServeTLS(listener, "", "")
	}()
	t.Cleanup(func() { _ = server.Close() })

	_, port, err := net.SplitHostPort(listener.Addr().String())
	if err != nil {
		t.Fatalf("split listener address: %v", err)
	}
	return "https://" + listener.Addr().String(), port
}

func isHybridCurve(id tls.CurveID) bool {
	switch id {
	case tls.X25519MLKEM768, tls.SecP256r1MLKEM768, tls.SecP384r1MLKEM1024:
		return true
	default:
		return false
	}
}

func TestTLSMTLSAndCRL(t *testing.T) {
	pki := newTestPKI(t)
	dir := t.TempDir()
	now := time.Now()
	certPath, keyPath := writeTestPair(t, dir, "server", pki.server)
	caPath := writeTestCA(t, dir, pki.ca)
	crlPath := writeTestCRL(t, dir, pki.ca, []int64{42}, now.Add(-time.Hour), now.Add(time.Hour))

	runtime := buildTestTLSRuntime(t, &tlsSettings{
		certFile:      certPath,
		keyFile:       keyPath,
		minVersion:    tls.VersionTLS13,
		clientCAFile:  caPath,
		clientCRLFile: crlPath,
	})
	baseURL, _ := startTestTLSServer(t, testWebhookConfig(), runtime)
	roots := testRoots(pki.ca)

	// A valid client certificate works and negotiates a hybrid PQC key exchange.
	good := newTestTLSClient(t, roots, pki.client)
	status, _, state, err := tryTestWebhook(good, baseURL)
	if err != nil || status != http.StatusOK {
		t.Fatalf("valid mTLS request = %d, %v; want 200", status, err)
	}
	if state == nil {
		t.Fatal("response has no TLS state")
	}
	if !isHybridCurve(state.CurveID) {
		t.Fatalf("negotiated curve = %s, want a hybrid PQC curve", state.CurveID)
	}
	if state.Version != tls.VersionTLS13 {
		t.Fatalf("TLS version = %s, want TLS 1.3", tls.VersionName(state.Version))
	}

	// No client certificate: probes still work, webhook is rejected.
	noCert := newTestTLSClient(t, roots, nil)
	resp, err := noCert.Get(baseURL + healthPath)
	if err != nil {
		t.Fatalf("healthz without client cert: %v", err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("healthz status = %d, want 200", resp.StatusCode)
	}
	resp, err = noCert.Get(baseURL + readyPath)
	if err != nil {
		t.Fatalf("readyz without client cert: %v", err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("readyz status = %d, want 200", resp.StatusCode)
	}
	status, _, _, err = tryTestWebhook(noCert, baseURL)
	if err != nil || status != http.StatusUnauthorized {
		t.Fatalf("webhook without client cert = %d, %v; want 401", status, err)
	}

	// Non-probe paths are denied by default without a client certificate.
	resp, err = noCert.Get(baseURL + "/other")
	if err != nil {
		t.Fatalf("unknown path without client cert: %v", err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusUnauthorized {
		t.Fatalf("unknown path without client cert = %d, want 401", resp.StatusCode)
	}
	resp, err = good.Get(baseURL + "/other")
	if err != nil {
		t.Fatalf("unknown path with client cert: %v", err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusNotFound {
		t.Fatalf("unknown path with client cert = %d, want 404", resp.StatusCode)
	}

	// Revoked client certificate fails at the handshake.
	revoked := newTestTLSClient(t, roots, pki.revoked)
	if _, _, _, err := tryTestWebhook(revoked, baseURL); err == nil {
		t.Fatal("revoked client certificate was accepted")
	}

	// A certificate from another CA is rejected (handshake or 401).
	otherCA := newTestCA(t)
	untrustedLeaf := otherCA.issue(t, 77, "untrusted", newTestECDSAKey(t), nil, []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth})
	untrusted := newTestTLSClient(t, roots, untrustedLeaf)
	status, _, _, err = tryTestWebhook(untrusted, baseURL)
	if err == nil && status != http.StatusUnauthorized {
		t.Fatalf("untrusted client certificate = %d, %v; want failure or 401", status, err)
	}

	// TLS 1.2 is rejected when the minimum is 1.3.
	tls12Config := &tls.Config{
		RootCAs:      roots,
		ServerName:   "localhost",
		MinVersion:   tls.VersionTLS12,
		MaxVersion:   tls.VersionTLS12,
		Certificates: []tls.Certificate{testPair(t, pki.client)},
	}
	tls12 := &http.Client{Timeout: 5 * time.Second, Transport: &http.Transport{TLSClientConfig: tls12Config}}
	if _, _, _, err := tryTestWebhook(tls12, baseURL); err == nil {
		t.Fatal("TLS 1.2 client was accepted")
	}

	// CRL updates must affect the next request on a keep-alive connection.
	var dials atomic.Int64
	transport := &http.Transport{
		TLSClientConfig: &tls.Config{
			RootCAs:      roots,
			ServerName:   "localhost",
			MinVersion:   tls.VersionTLS13,
			Certificates: []tls.Certificate{testPair(t, pki.client)},
		},
		DialContext: func(ctx context.Context, network, addr string) (net.Conn, error) {
			dials.Add(1)
			return (&net.Dialer{Timeout: 3 * time.Second}).DialContext(ctx, network, addr)
		},
	}
	keepAlive := &http.Client{Timeout: 5 * time.Second, Transport: transport}
	status, _, _, err = tryTestWebhook(keepAlive, baseURL)
	if err != nil || status != http.StatusOK {
		t.Fatalf("keep-alive request before revocation = %d, %v; want 200", status, err)
	}
	if dials.Load() != 1 {
		t.Fatalf("dials = %d, want 1", dials.Load())
	}

	if err := os.WriteFile(crlPath, testCRLPEMWithNumber(t, pki.ca, 2, []int64{42, 43}, now.Add(-time.Hour), now.Add(time.Hour)), 0o600); err != nil {
		t.Fatalf("rewrite CRL: %v", err)
	}
	touchTestFile(t, crlPath)
	status, _, _, err = tryTestWebhook(keepAlive, baseURL)
	if err != nil || status != http.StatusForbidden {
		t.Fatalf("keep-alive request after revocation = %d, %v; want 403", status, err)
	}
	if dials.Load() != 1 {
		t.Fatalf("dials after revocation = %d, want 1 (connection should be reused)", dials.Load())
	}

	// Expired CRL: 503 on keep-alive, handshake failure on new connections.
	if err := os.WriteFile(crlPath, testCRLPEMWithNumber(t, pki.ca, 3, nil, now.Add(-2*time.Hour), now.Add(-time.Hour)), 0o600); err != nil {
		t.Fatalf("rewrite CRL: %v", err)
	}
	touchTestFile(t, crlPath)
	status, _, _, err = tryTestWebhook(keepAlive, baseURL)
	if err != nil || status != http.StatusServiceUnavailable {
		t.Fatalf("keep-alive request with expired CRL = %d, %v; want 503", status, err)
	}
	fresh := newTestTLSClient(t, roots, pki.client)
	if _, _, _, err := tryTestWebhook(fresh, baseURL); err == nil {
		t.Fatal("new connection with expired CRL was accepted")
	}
	resp, err = noCert.Get(baseURL + readyPath)
	if err != nil {
		t.Fatalf("readyz with expired CRL: %v", err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusServiceUnavailable {
		t.Fatalf("readyz with expired CRL = %d, want 503", resp.StatusCode)
	}

	// A valid CRL restores service and readiness without a restart.
	if err := os.WriteFile(crlPath, testCRLPEMWithNumber(t, pki.ca, 4, nil, now.Add(-time.Hour), now.Add(time.Hour)), 0o600); err != nil {
		t.Fatalf("rewrite CRL: %v", err)
	}
	touchTestFile(t, crlPath)
	resp, err = noCert.Get(baseURL + readyPath)
	if err != nil {
		t.Fatalf("readyz after CRL recovery: %v", err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("readyz after CRL recovery = %d, want 200", resp.StatusCode)
	}
	status, _, _, err = tryTestWebhook(keepAlive, baseURL)
	if err != nil || status != http.StatusOK {
		t.Fatalf("keep-alive request after CRL recovery = %d, %v; want 200", status, err)
	}
}

func TestTLSCertificateReload(t *testing.T) {
	pki := newTestPKI(t)
	dir := t.TempDir()
	certPath, keyPath := writeTestPair(t, dir, "server", pki.server)

	runtime := buildTestTLSRuntime(t, &tlsSettings{
		certFile:   certPath,
		keyFile:    keyPath,
		minVersion: tls.VersionTLS13,
	})
	baseURL, _ := startTestTLSServer(t, testWebhookConfig(), runtime)

	newLeaf := pki.ca.issue(t, 12, "server-reloaded", newTestECDSAKey(t), []string{"localhost"}, []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth})
	if err := os.WriteFile(certPath, testCertPEM(newLeaf), 0o600); err != nil {
		t.Fatalf("rewrite certificate: %v", err)
	}
	if err := os.WriteFile(keyPath, testKeyPEM(t, newLeaf), 0o600); err != nil {
		t.Fatalf("rewrite key: %v", err)
	}
	touchTestFile(t, certPath)
	touchTestFile(t, keyPath)

	client := newTestTLSClient(t, testRoots(pki.ca), nil)
	status, _, state, err := tryTestWebhook(client, baseURL)
	if err != nil || status != http.StatusOK {
		t.Fatalf("request after certificate reload = %d, %v; want 200", status, err)
	}
	if state == nil || len(state.PeerCertificates) == 0 {
		t.Fatal("response has no peer certificate")
	}
	if got := state.PeerCertificates[0].SerialNumber.String(); got != "12" {
		t.Fatalf("server certificate serial = %s, want 12", got)
	}
}

func TestTLSListenerRejectsPlaintext(t *testing.T) {
	pki := newTestPKI(t)
	dir := t.TempDir()
	certPath, keyPath := writeTestPair(t, dir, "server", pki.server)
	runtime := buildTestTLSRuntime(t, &tlsSettings{
		certFile:   certPath,
		keyFile:    keyPath,
		minVersion: tls.VersionTLS13,
	})
	baseURL, _ := startTestTLSServer(t, testWebhookConfig(), runtime)

	plainURL := "http://" + strings.TrimPrefix(baseURL, "https://") + healthPath
	resp, err := http.Get(plainURL)
	if err != nil {
		return
	}
	defer resp.Body.Close()
	body, _ := io.ReadAll(io.LimitReader(resp.Body, 1024))
	if resp.StatusCode == http.StatusOK || strings.Contains(string(body), `"status":"ok"`) {
		t.Fatalf("plaintext HTTP reached the handler: status=%d body=%q", resp.StatusCode, body)
	}
}

func TestTLSMinVersion12(t *testing.T) {
	pki := newTestPKI(t)
	dir := t.TempDir()
	certPath, keyPath := writeTestPair(t, dir, "server", pki.server)

	runtime := buildTestTLSRuntime(t, &tlsSettings{
		certFile:   certPath,
		keyFile:    keyPath,
		minVersion: tls.VersionTLS12,
	})
	baseURL, _ := startTestTLSServer(t, testWebhookConfig(), runtime)

	clientTLS := &tls.Config{
		RootCAs:    testRoots(pki.ca),
		ServerName: "localhost",
		MinVersion: tls.VersionTLS12,
		MaxVersion: tls.VersionTLS12,
	}
	client := &http.Client{Timeout: 5 * time.Second, Transport: &http.Transport{TLSClientConfig: clientTLS}}
	status, _, state, err := tryTestWebhook(client, baseURL)
	if err != nil || status != http.StatusOK {
		t.Fatalf("TLS 1.2 request = %d, %v; want 200", status, err)
	}
	if state == nil || state.Version != tls.VersionTLS12 {
		t.Fatalf("TLS version = %v, want TLS 1.2", state)
	}
}

func TestTLSMLDSAServerCertificate(t *testing.T) {
	pki := newTestPKI(t)
	dir := t.TempDir()
	mlLeaf := newTestMLDSALeaf(t, pki.ca)
	certPath, keyPath := writeTestPair(t, dir, "ml-server", mlLeaf)

	runtime := buildTestTLSRuntime(t, &tlsSettings{
		certFile:   certPath,
		keyFile:    keyPath,
		minVersion: tls.VersionTLS13,
	})
	baseURL, _ := startTestTLSServer(t, testWebhookConfig(), runtime)
	client := newTestTLSClient(t, testRoots(pki.ca), nil)
	status, _, state, err := tryTestWebhook(client, baseURL)
	if err != nil || status != http.StatusOK {
		t.Fatalf("ML-DSA server certificate request = %d, %v; want 200", status, err)
	}
	if state == nil || state.Version != tls.VersionTLS13 {
		t.Fatalf("ML-DSA connection version = %v, want TLS 1.3", state)
	}
	if state.PeerCertificates[0].PublicKeyAlgorithm != x509.MLDSA {
		t.Fatalf("certificate public key algorithm = %s, want ML-DSA", state.PeerCertificates[0].PublicKeyAlgorithm)
	}
}

func TestSelfTestTLSRejectsWrongPinnedCertificate(t *testing.T) {
	pki := newTestPKI(t)
	dir := t.TempDir()
	certPath, keyPath := writeTestPair(t, dir, "server", pki.server)
	runtime := buildTestTLSRuntime(t, &tlsSettings{
		certFile:   certPath,
		keyFile:    keyPath,
		minVersion: tls.VersionTLS13,
	})
	_, port := startTestTLSServer(t, testWebhookConfig(), runtime)

	// The self-test pins a different certificate than the server presents.
	otherLeaf := pki.ca.issue(t, 99, "other-server", newTestECDSAKey(t), []string{"localhost"}, []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth})
	otherCert, otherKey := writeTestPair(t, dir, "other-server", otherLeaf)
	env := map[string]string{
		"FEISHU_WEBHOOK_URL": validWebhookURL,
		"WEBHOOK_TOKEN":      testToken,
		"PORT":               port,
		"TLS_CERT_FILE":      otherCert,
		"TLS_KEY_FILE":       otherKey,
	}
	var stdout strings.Builder
	code := runSelfTest(func(key string) string { return env[key] }, &stdout, defaultSelfTestClient())
	if code != 1 {
		t.Fatalf("self-test with wrong pinned certificate exit code = %d, want 1; output: %s", code, stdout.String())
	}
	if !strings.Contains(stdout.String(), "local webhook request") || !strings.Contains(stdout.String(), "TLS_CERT_FILE") {
		t.Fatalf("output = %q, want local webhook request and TLS_CERT_FILE hint", stdout.String())
	}
}

func TestSelfTestOverTLSWithoutMTLS(t *testing.T) {
	pki := newTestPKI(t)
	dir := t.TempDir()
	certPath, keyPath := writeTestPair(t, dir, "server", pki.server)

	runtime := buildTestTLSRuntime(t, &tlsSettings{
		certFile:   certPath,
		keyFile:    keyPath,
		minVersion: tls.VersionTLS13,
	})
	_, port := startTestTLSServer(t, testWebhookConfig(), runtime)

	env := map[string]string{
		"FEISHU_WEBHOOK_URL": validWebhookURL,
		"WEBHOOK_TOKEN":      testToken,
		"PORT":               port,
		"TLS_CERT_FILE":      certPath,
		"TLS_KEY_FILE":       keyPath,
	}
	var stdout strings.Builder
	code := runSelfTest(func(key string) string { return env[key] }, &stdout, defaultSelfTestClient())
	if code != 0 {
		t.Fatalf("self-test exit code = %d, want 0; output: %s", code, stdout.String())
	}
	if !strings.Contains(stdout.String(), "self-test passed") {
		t.Fatalf("output = %q, want self-test passed", stdout.String())
	}
}

func TestSelfTestOverTLSMLDSA(t *testing.T) {
	pki := newTestPKI(t)
	dir := t.TempDir()
	mlLeaf := newTestMLDSALeaf(t, pki.ca)
	certPath, keyPath := writeTestPair(t, dir, "ml-server", mlLeaf)

	runtime := buildTestTLSRuntime(t, &tlsSettings{
		certFile:   certPath,
		keyFile:    keyPath,
		minVersion: tls.VersionTLS13,
	})
	_, port := startTestTLSServer(t, testWebhookConfig(), runtime)

	env := map[string]string{
		"FEISHU_WEBHOOK_URL": validWebhookURL,
		"WEBHOOK_TOKEN":      testToken,
		"PORT":               port,
		"TLS_CERT_FILE":      certPath,
		"TLS_KEY_FILE":       keyPath,
	}
	var stdout strings.Builder
	code := runSelfTest(func(key string) string { return env[key] }, &stdout, defaultSelfTestClient())
	if code != 0 {
		t.Fatalf("ML-DSA self-test exit code = %d, want 0; output: %s", code, stdout.String())
	}
	if !strings.Contains(stdout.String(), "self-test passed") {
		t.Fatalf("output = %q, want self-test passed", stdout.String())
	}
}

func TestSelfTestOverTLS(t *testing.T) {
	pki := newTestPKI(t)
	dir := t.TempDir()
	certPath, keyPath := writeTestPair(t, dir, "server", pki.server)
	caPath := writeTestCA(t, dir, pki.ca)
	clientCert, clientKey := writeTestPair(t, dir, "client", pki.client)

	runtime := buildTestTLSRuntime(t, &tlsSettings{
		certFile:     certPath,
		keyFile:      keyPath,
		minVersion:   tls.VersionTLS13,
		clientCAFile: caPath,
	})
	baseURL, port := startTestTLSServer(t, testWebhookConfig(), runtime)
	_ = baseURL

	env := map[string]string{
		"FEISHU_WEBHOOK_URL":            validWebhookURL,
		"WEBHOOK_TOKEN":                 testToken,
		"PORT":                          port,
		"TLS_CERT_FILE":                 certPath,
		"TLS_KEY_FILE":                  keyPath,
		"TLS_CLIENT_CA_FILE":            caPath,
		"TLS_SELFTEST_CLIENT_CERT_FILE": clientCert,
		"TLS_SELFTEST_CLIENT_KEY_FILE":  clientKey,
	}
	var stdout strings.Builder
	code := runSelfTest(func(key string) string { return env[key] }, &stdout, defaultSelfTestClient())
	if code != 0 {
		t.Fatalf("self-test exit code = %d, want 0; output: %s", code, stdout.String())
	}
	if !strings.Contains(stdout.String(), "self-test passed") {
		t.Fatalf("output = %q, want self-test passed", stdout.String())
	}
	if strings.Contains(stdout.String(), testToken) || strings.Contains(stdout.String(), validWebhookURL) {
		t.Fatalf("output must not contain secrets: %s", stdout.String())
	}

	// Without a self-test client certificate, report the actionable variable.
	delete(env, "TLS_SELFTEST_CLIENT_CERT_FILE")
	delete(env, "TLS_SELFTEST_CLIENT_KEY_FILE")
	stdout.Reset()
	code = runSelfTest(func(key string) string { return env[key] }, &stdout, defaultSelfTestClient())
	if code != 1 {
		t.Fatalf("self-test without client cert exit code = %d, want 1; output: %s", code, stdout.String())
	}
	if !strings.Contains(stdout.String(), "TLS_SELFTEST_CLIENT_CERT_FILE") {
		t.Fatalf("output = %q, want TLS_SELFTEST_CLIENT_CERT_FILE hint", stdout.String())
	}
}

func TestTLSIntermediateCAAndCRL(t *testing.T) {
	root := newTestCA(t)
	intermediate := newTestIntermediateCA(t, root, "intermediate CA")
	serverKey := newTestECDSAKey(t)
	server := root.issue(t, 10, "server", serverKey, []string{"localhost"}, []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth})
	client := intermediate.issue(t, 60, "am-intermediate", newTestECDSAKey(t), nil, []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth})
	revoked := intermediate.issue(t, 61, "am-intermediate-revoked", newTestECDSAKey(t), nil, []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth})

	dir := t.TempDir()
	now := time.Now()
	certPath, keyPath := writeTestPair(t, dir, "server", server)
	caBundlePath := writeTestCABundle(t, dir, "client-ca.pem", root, intermediate)
	crlPath := writeTestCRL(t, dir, intermediate, []int64{61}, now.Add(-time.Hour), now.Add(time.Hour))

	runtime := buildTestTLSRuntime(t, &tlsSettings{
		certFile:      certPath,
		keyFile:       keyPath,
		minVersion:    tls.VersionTLS13,
		clientCAFile:  caBundlePath,
		clientCRLFile: crlPath,
	})
	baseURL, _ := startTestTLSServer(t, testWebhookConfig(), runtime)
	roots := testRoots(root)

	good := newTestTLSClient(t, roots, client)
	status, _, _, err := tryTestWebhook(good, baseURL)
	if err != nil || status != http.StatusOK {
		t.Fatalf("intermediate-issued client = %d, %v; want 200", status, err)
	}

	bad := newTestTLSClient(t, roots, revoked)
	if _, _, _, err := tryTestWebhook(bad, baseURL); err == nil {
		t.Fatal("revoked intermediate-issued client was accepted")
	}
}

func TestTLSMultipleIssuerCRLs(t *testing.T) {
	caA := newTestCA(t)
	caB := newTestCA(t)
	now := time.Now()
	server := caA.issue(t, 10, "server", newTestECDSAKey(t), []string{"localhost"}, []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth})
	clientA := caA.issue(t, 70, "client-a", newTestECDSAKey(t), nil, []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth})
	clientB := caB.issue(t, 71, "client-b", newTestECDSAKey(t), nil, []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth})

	dir := t.TempDir()
	certPath, keyPath := writeTestPair(t, dir, "server", server)
	caBundlePath := writeTestCABundle(t, dir, "client-ca.pem", caA, caB)
	bundle := func(numberA, numberB int64, revokedA, revokedB []int64) []byte {
		out := testCRLPEMWithNumber(t, caA, numberA, revokedA, now.Add(-time.Hour), now.Add(time.Hour))
		return append(out, testCRLPEMWithNumber(t, caB, numberB, revokedB, now.Add(-time.Hour), now.Add(time.Hour))...)
	}
	crlPath := writeTestFile(t, dir, "client.crl", bundle(1, 1, nil, nil))
	writeBundle := func(data []byte) {
		t.Helper()
		if err := os.WriteFile(crlPath, data, 0o600); err != nil {
			t.Fatalf("write CRL bundle: %v", err)
		}
		touchTestFile(t, crlPath)
	}

	runtime := buildTestTLSRuntime(t, &tlsSettings{
		certFile:      certPath,
		keyFile:       keyPath,
		minVersion:    tls.VersionTLS13,
		clientCAFile:  caBundlePath,
		clientCRLFile: crlPath,
	})
	baseURL, _ := startTestTLSServer(t, testWebhookConfig(), runtime)
	roots := testRoots(caA)

	// Keep-alive connection for client A.
	var dials atomic.Int64
	transport := &http.Transport{
		TLSClientConfig: &tls.Config{
			RootCAs:      roots,
			ServerName:   "localhost",
			MinVersion:   tls.VersionTLS13,
			Certificates: []tls.Certificate{testPair(t, clientA)},
		},
		DialContext: func(ctx context.Context, network, addr string) (net.Conn, error) {
			dials.Add(1)
			return (&net.Dialer{Timeout: 3 * time.Second}).DialContext(ctx, network, addr)
		},
	}
	clientAHTTP := &http.Client{Timeout: 5 * time.Second, Transport: transport}
	status, _, _, err := tryTestWebhook(clientAHTTP, baseURL)
	if err != nil || status != http.StatusOK {
		t.Fatalf("client A before revocation = %d, %v; want 200", status, err)
	}
	if dials.Load() != 1 {
		t.Fatalf("dials = %d, want 1", dials.Load())
	}

	// Revoke client A without touching issuer B.
	writeBundle(bundle(2, 2, []int64{70}, nil))
	status, _, _, err = tryTestWebhook(clientAHTTP, baseURL)
	if err != nil || status != http.StatusForbidden {
		t.Fatalf("client A after revocation = %d, %v; want 403", status, err)
	}
	if dials.Load() != 1 {
		t.Fatalf("dials after revocation = %d, want 1 (connection should be reused)", dials.Load())
	}

	// Issuer B's client is unaffected by issuer A's revocation.
	clientBHTTP := newTestTLSClient(t, roots, clientB)
	status, _, _, err = tryTestWebhook(clientBHTTP, baseURL)
	if err != nil || status != http.StatusOK {
		t.Fatalf("client B = %d, %v; want 200", status, err)
	}

	// Removing issuer A fails its clients closed.
	writeBundle(testCRLPEMWithNumber(t, caB, 3, nil, now.Add(-time.Hour), now.Add(time.Hour)))
	status, _, _, err = tryTestWebhook(clientAHTTP, baseURL)
	if err != nil || status != http.StatusForbidden {
		t.Fatalf("client A without CRL coverage = %d, %v; want 403", status, err)
	}
	freshA := newTestTLSClient(t, roots, clientA)
	if _, _, _, err := tryTestWebhook(freshA, baseURL); err == nil {
		t.Fatal("new client A connection without CRL coverage was accepted")
	}
	status, _, _, err = tryTestWebhook(clientBHTTP, baseURL)
	if err != nil || status != http.StatusOK {
		t.Fatalf("client B after issuer A removal = %d, %v; want 200", status, err)
	}
}

func TestTLSResumptionChecksCRL(t *testing.T) {
	pki := newTestPKI(t)
	dir := t.TempDir()
	now := time.Now()
	certPath, keyPath := writeTestPair(t, dir, "server", pki.server)
	caPath := writeTestCA(t, dir, pki.ca)
	crlPath := writeTestCRL(t, dir, pki.ca, []int64{42}, now.Add(-time.Hour), now.Add(time.Hour))

	runtime := buildTestTLSRuntime(t, &tlsSettings{
		certFile:      certPath,
		keyFile:       keyPath,
		minVersion:    tls.VersionTLS13,
		clientCAFile:  caPath,
		clientCRLFile: crlPath,
	})
	baseURL, _ := startTestTLSServer(t, testWebhookConfig(), runtime)
	roots := testRoots(pki.ca)

	transport := &http.Transport{
		TLSClientConfig: &tls.Config{
			RootCAs:            roots,
			ServerName:         "localhost",
			MinVersion:         tls.VersionTLS13,
			Certificates:       []tls.Certificate{testPair(t, pki.client)},
			ClientSessionCache: tls.NewLRUClientSessionCache(4),
		},
		DisableKeepAlives: true,
	}
	client := &http.Client{Timeout: 5 * time.Second, Transport: transport}

	status, _, state, err := tryTestWebhook(client, baseURL)
	if err != nil || status != http.StatusOK {
		t.Fatalf("first request = %d, %v; want 200", status, err)
	}
	if state.DidResume {
		t.Fatal("first connection unexpectedly resumed")
	}

	// Wait for a resumed session.
	deadline := time.Now().Add(2 * time.Second)
	for {
		status, _, state, err = tryTestWebhook(client, baseURL)
		if err != nil || status != http.StatusOK {
			t.Fatalf("resumed request = %d, %v; want 200", status, err)
		}
		if state.DidResume {
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("connection did not resume the TLS session")
		}
		time.Sleep(25 * time.Millisecond)
	}

	// Revoking the client must also reject a resumed handshake.
	if err := os.WriteFile(crlPath, testCRLPEMWithNumber(t, pki.ca, 2, []int64{42, 43}, now.Add(-time.Hour), now.Add(time.Hour)), 0o600); err != nil {
		t.Fatalf("rewrite CRL: %v", err)
	}
	touchTestFile(t, crlPath)
	if _, _, _, err := tryTestWebhook(client, baseURL); err == nil {
		t.Fatal("resumed connection ignored the updated CRL")
	}
}

func TestMainTLSServesAndShutsDown(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("SIGTERM is not supported on windows")
	}
	binary := buildTestBinary(t)
	pki := newTestPKI(t)
	dir := t.TempDir()
	now := time.Now()
	certPath, keyPath := writeTestPair(t, dir, "server", pki.server)
	caPath := writeTestCA(t, dir, pki.ca)
	crlPath := writeTestCRL(t, dir, pki.ca, []int64{42}, now.Add(-time.Hour), now.Add(time.Hour))
	port := freePort(t)

	cmd := exec.Command(binary)
	cmd.Env = []string{
		"FEISHU_WEBHOOK_URL=" + validWebhookURL,
		"WEBHOOK_TOKEN=" + testToken,
		"PORT=" + port,
		"TLS_CERT_FILE=" + certPath,
		"TLS_KEY_FILE=" + keyPath,
		"TLS_CLIENT_CA_FILE=" + caPath,
		"TLS_CLIENT_CRL_FILE=" + crlPath,
	}
	var output syncBuffer
	cmd.Stdout = &output
	cmd.Stderr = &output
	if err := cmd.Start(); err != nil {
		t.Fatalf("start: %v", err)
	}
	t.Cleanup(func() {
		if cmd.ProcessState == nil {
			_ = cmd.Process.Kill()
			_, _ = cmd.Process.Wait()
		}
	})

	client := &http.Client{
		Timeout: 500 * time.Millisecond,
		Transport: &http.Transport{TLSClientConfig: &tls.Config{
			RootCAs:    testRoots(pki.ca),
			ServerName: "localhost",
			MinVersion: tls.VersionTLS13,
		}},
	}
	url := "https://127.0.0.1:" + port + healthPath
	deadline := time.Now().Add(5 * time.Second)
	for {
		resp, err := client.Get(url)
		if err == nil {
			resp.Body.Close()
			if resp.StatusCode == http.StatusOK {
				break
			}
		}
		if time.Now().After(deadline) {
			t.Fatalf("server did not become healthy; output: %s", output.String())
		}
		time.Sleep(25 * time.Millisecond)
	}
	for _, want := range []string{`"tls_enabled":true`, `"mtls":true`, `"crl_issuers":1`} {
		if !strings.Contains(output.String(), want) {
			t.Fatalf("startup log missing %s; output: %s", want, output.String())
		}
	}

	if err := cmd.Process.Signal(syscall.SIGTERM); err != nil {
		t.Fatalf("signal: %v", err)
	}
	done := make(chan error, 1)
	go func() { done <- cmd.Wait() }()
	select {
	case err := <-done:
		if err != nil {
			t.Fatalf("wait = %v; output: %s", err, output.String())
		}
	case <-time.After(10 * time.Second):
		_ = cmd.Process.Kill()
		t.Fatalf("server did not exit after SIGTERM; output: %s", output.String())
	}
	if !strings.Contains(output.String(), "shutdown_complete") {
		t.Fatalf("output = %q, want shutdown_complete", output.String())
	}
}
