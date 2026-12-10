package main

import (
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/mldsa"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"encoding/base64"
	"encoding/pem"
	"errors"
	"io"
	"log/slog"
	"math/big"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

type testCA struct {
	cert *x509.Certificate
	der  []byte
	key  *ecdsa.PrivateKey
}

type testLeaf struct {
	cert *x509.Certificate
	der  []byte
	key  crypto.Signer
}

type testPKI struct {
	ca      *testCA
	server  *testLeaf
	client  *testLeaf
	revoked *testLeaf
}

func newTestECDSAKey(t *testing.T) *ecdsa.PrivateKey {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("generate key: %v", err)
	}
	return key
}

func newTestCA(t *testing.T) *testCA {
	t.Helper()
	key := newTestECDSAKey(t)
	now := time.Now()
	template := &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{CommonName: "test CA"},
		NotBefore:             now.Add(-time.Hour),
		NotAfter:              now.Add(24 * time.Hour),
		IsCA:                  true,
		BasicConstraintsValid: true,
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageCRLSign | x509.KeyUsageDigitalSignature,
		SubjectKeyId:          []byte{1, 2, 3, 4, 5, 6, 7, 8},
	}
	der, err := x509.CreateCertificate(rand.Reader, template, template, &key.PublicKey, key)
	if err != nil {
		t.Fatalf("create CA: %v", err)
	}
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatalf("parse CA: %v", err)
	}
	return &testCA{cert: cert, der: der, key: key}
}

func (ca *testCA) issue(t *testing.T, serial int64, cn string, key crypto.Signer, dns []string, usages []x509.ExtKeyUsage) *testLeaf {
	t.Helper()
	return ca.issueSAN(t, serial, cn, key, dns, []net.IP{net.ParseIP("127.0.0.1")}, usages)
}

func (ca *testCA) issueSAN(t *testing.T, serial int64, cn string, key crypto.Signer, dns []string, ips []net.IP, usages []x509.ExtKeyUsage) *testLeaf {
	t.Helper()
	now := time.Now()
	template := &x509.Certificate{
		SerialNumber:          big.NewInt(serial),
		Subject:               pkix.Name{CommonName: cn},
		NotBefore:             now.Add(-time.Hour),
		NotAfter:              now.Add(24 * time.Hour),
		KeyUsage:              x509.KeyUsageDigitalSignature,
		ExtKeyUsage:           usages,
		BasicConstraintsValid: true,
		DNSNames:              dns,
		IPAddresses:           ips,
	}
	der, err := x509.CreateCertificate(rand.Reader, template, ca.cert, key.Public(), ca.key)
	if err != nil {
		t.Fatalf("issue certificate %q: %v", cn, err)
	}
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatalf("parse certificate %q: %v", cn, err)
	}
	return &testLeaf{cert: cert, der: der, key: key}
}

func newTestPKI(t *testing.T) *testPKI {
	t.Helper()
	ca := newTestCA(t)
	serverKey := newTestECDSAKey(t)
	clientKey := newTestECDSAKey(t)
	revokedKey := newTestECDSAKey(t)
	return &testPKI{
		ca:     ca,
		server: ca.issue(t, 10, "server", serverKey, []string{"localhost"}, []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}),
		client: ca.issue(t, 43, "alertmanager", clientKey, nil, []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth}),
		revoked: ca.issue(t, 42, "alertmanager-revoked", revokedKey, nil,
			[]x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth}),
	}
}

func newTestMLDSALeaf(t *testing.T, ca *testCA) *testLeaf {
	t.Helper()
	key, err := mldsa.GenerateKey(mldsa.MLDSA65())
	if err != nil {
		t.Fatalf("generate ML-DSA key: %v", err)
	}
	leaf := ca.issue(t, 11, "ml-server", key, []string{"localhost"}, []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth})
	return leaf
}

func testCertPEM(leaf *testLeaf) []byte {
	return pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: leaf.der})
}

func testKeyPEM(t *testing.T, leaf *testLeaf) []byte {
	t.Helper()
	der, err := x509.MarshalPKCS8PrivateKey(leaf.key)
	if err != nil {
		t.Fatalf("marshal private key: %v", err)
	}
	return pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der})
}

func testPair(t *testing.T, leaf *testLeaf) tls.Certificate {
	t.Helper()
	pair, err := tls.X509KeyPair(testCertPEM(leaf), testKeyPEM(t, leaf))
	if err != nil {
		t.Fatalf("build key pair: %v", err)
	}
	return pair
}

func writeTestFile(t *testing.T, dir, name string, data []byte) string {
	t.Helper()
	path := filepath.Join(dir, name)
	if err := os.WriteFile(path, data, 0o600); err != nil {
		t.Fatalf("write %s: %v", name, err)
	}
	return path
}

func writeTestPair(t *testing.T, dir, name string, leaf *testLeaf) (string, string) {
	t.Helper()
	certPath := writeTestFile(t, dir, name+".pem", testCertPEM(leaf))
	keyPath := writeTestFile(t, dir, name+"-key.pem", testKeyPEM(t, leaf))
	return certPath, keyPath
}

func writeTestCA(t *testing.T, dir string, ca *testCA) string {
	t.Helper()
	der := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: ca.der})
	return writeTestFile(t, dir, "ca.pem", der)
}

func writeTestCABundle(t *testing.T, dir, name string, cas ...*testCA) string {
	t.Helper()
	var bundle []byte
	for _, ca := range cas {
		bundle = append(bundle, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: ca.der})...)
	}
	return writeTestFile(t, dir, name, bundle)
}

func newTestIntermediateCA(t *testing.T, root *testCA, cn string) *testCA {
	t.Helper()
	key := newTestECDSAKey(t)
	now := time.Now()
	template := &x509.Certificate{
		SerialNumber:          big.NewInt(2),
		Subject:               pkix.Name{CommonName: cn},
		NotBefore:             now.Add(-time.Hour),
		NotAfter:              now.Add(24 * time.Hour),
		IsCA:                  true,
		BasicConstraintsValid: true,
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageCRLSign | x509.KeyUsageDigitalSignature,
		SubjectKeyId:          []byte{9, 9, 9, 9},
	}
	der, err := x509.CreateCertificate(rand.Reader, template, root.cert, &key.PublicKey, root.key)
	if err != nil {
		t.Fatalf("create intermediate CA: %v", err)
	}
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatalf("parse intermediate CA: %v", err)
	}
	return &testCA{cert: cert, der: der, key: key}
}

func testCRLPEM(t *testing.T, ca *testCA, revoked []int64, thisUpdate, nextUpdate time.Time) []byte {
	t.Helper()
	return testCRLPEMWithNumber(t, ca, 1, revoked, thisUpdate, nextUpdate)
}

func testCRLPEMWithNumber(t *testing.T, ca *testCA, number int64, revoked []int64, thisUpdate, nextUpdate time.Time) []byte {
	t.Helper()
	entries := make([]x509.RevocationListEntry, 0, len(revoked))
	for _, serial := range revoked {
		entries = append(entries, x509.RevocationListEntry{
			SerialNumber:   big.NewInt(serial),
			RevocationTime: thisUpdate.Add(time.Minute),
			ReasonCode:     1,
		})
	}
	der, err := x509.CreateRevocationList(rand.Reader, &x509.RevocationList{
		Number:                    big.NewInt(number),
		ThisUpdate:                thisUpdate,
		NextUpdate:                nextUpdate,
		RevokedCertificateEntries: entries,
	}, ca.cert, ca.key)
	if err != nil {
		t.Fatalf("create CRL: %v", err)
	}
	return pem.EncodeToMemory(&pem.Block{Type: "X509 CRL", Bytes: der})
}

func writeTestCRL(t *testing.T, dir string, ca *testCA, revoked []int64, thisUpdate, nextUpdate time.Time) string {
	t.Helper()
	return writeTestFile(t, dir, "client.crl", testCRLPEM(t, ca, revoked, thisUpdate, nextUpdate))
}

var testTouchCounter atomic.Int64

func touchTestFile(t *testing.T, path string) {
	t.Helper()
	future := time.Now().Add(2 * time.Second).Add(time.Duration(testTouchCounter.Add(1)) * time.Second)
	if err := os.Chtimes(path, future, future); err != nil {
		t.Fatalf("touch %s: %v", path, err)
	}
}

func testRoots(ca *testCA) *x509.CertPool {
	pool := x509.NewCertPool()
	pool.AddCert(ca.cert)
	return pool
}

func newTestTLSClient(t *testing.T, roots *x509.CertPool, leaf *testLeaf) *http.Client {
	t.Helper()
	config := &tls.Config{
		RootCAs:    roots,
		ServerName: "localhost",
		MinVersion: tls.VersionTLS13,
	}
	if leaf != nil {
		config.Certificates = []tls.Certificate{testPair(t, leaf)}
	}
	return &http.Client{
		Timeout:   5 * time.Second,
		Transport: &http.Transport{TLSClientConfig: config},
	}
}

func doTestWebhook(t *testing.T, client *http.Client, baseURL string) (int, []byte, *tls.ConnectionState) {
	t.Helper()
	status, body, state, err := tryTestWebhook(client, baseURL)
	if err != nil {
		t.Fatalf("post webhook: %v", err)
	}
	return status, body, state
}

func tryTestWebhook(client *http.Client, baseURL string) (int, []byte, *tls.ConnectionState, error) {
	req, err := http.NewRequest(http.MethodPost, baseURL+webhookPath, strings.NewReader(sampleJSON))
	if err != nil {
		return 0, nil, nil, err
	}
	req.Header.Set("Authorization", authorizationScheme+testToken)
	resp, err := client.Do(req)
	if err != nil {
		return 0, nil, nil, err
	}
	defer resp.Body.Close()
	body, err := io.ReadAll(io.LimitReader(resp.Body, 4096))
	if err != nil {
		return 0, nil, nil, err
	}
	return resp.StatusCode, body, resp.TLS, nil
}

func discardLogger() *slog.Logger {
	return slog.New(slog.NewJSONHandler(io.Discard, nil))
}

func TestParseTLSMinVersion(t *testing.T) {
	cases := []struct {
		raw     string
		want    uint16
		wantErr bool
	}{
		{"", tls.VersionTLS13, false},
		{"1.3", tls.VersionTLS13, false},
		{"TLS13", tls.VersionTLS13, false},
		{"1.2", tls.VersionTLS12, false},
		{"TLS12", tls.VersionTLS12, false},
		{"1.1", 0, true},
		{"TLS10", 0, true},
		{"nope", 0, true},
	}
	for _, tc := range cases {
		got, err := parseTLSMinVersion(tc.raw)
		if tc.wantErr {
			if err == nil {
				t.Fatalf("parseTLSMinVersion(%q) = %d, want error", tc.raw, got)
			}
			continue
		}
		if err != nil {
			t.Fatalf("parseTLSMinVersion(%q): %v", tc.raw, err)
		}
		if got != tc.want {
			t.Fatalf("parseTLSMinVersion(%q) = %d, want %d", tc.raw, got, tc.want)
		}
	}
}

func TestLoadTLSSettings(t *testing.T) {
	base := map[string]string{
		"TLS_CERT_FILE": "/tmp/server.pem",
		"TLS_KEY_FILE":  "/tmp/server-key.pem",
	}

	cases := []struct {
		name    string
		env     map[string]string
		wantErr bool
		wantNil bool
		check   func(*testing.T, *tlsSettings)
	}{
		{
			name:    "disabled",
			env:     map[string]string{},
			wantNil: true,
		},
		{
			name:    "missing key",
			env:     map[string]string{"TLS_CERT_FILE": "/tmp/server.pem"},
			wantErr: true,
		},
		{
			name:    "missing cert",
			env:     map[string]string{"TLS_KEY_FILE": "/tmp/server-key.pem"},
			wantErr: true,
		},
		{
			name:    "required without files",
			env:     map[string]string{"TLS_REQUIRED": "true"},
			wantErr: true,
		},
		{
			name:    "invalid required",
			env:     map[string]string{"TLS_REQUIRED": "maybe"},
			wantErr: true,
		},
		{
			name: "defaults",
			env:  base,
			check: func(t *testing.T, settings *tlsSettings) {
				if settings.minVersion != tls.VersionTLS13 {
					t.Fatalf("minVersion = %d, want TLS 1.3", settings.minVersion)
				}
				if settings.clientCAFile != "" {
					t.Fatalf("clientCAFile = %q, want empty", settings.clientCAFile)
				}
			},
		},
		{
			name: "tls12",
			env:  mergeTestEnv(base, map[string]string{"TLS_MIN_VERSION": "1.2"}),
			check: func(t *testing.T, settings *tlsSettings) {
				if settings.minVersion != tls.VersionTLS12 {
					t.Fatalf("minVersion = %d, want TLS 1.2", settings.minVersion)
				}
			},
		},
		{
			name:    "invalid min version",
			env:     mergeTestEnv(base, map[string]string{"TLS_MIN_VERSION": "1.0"}),
			wantErr: true,
		},
		{
			name: "client ca enables mtls",
			env:  mergeTestEnv(base, map[string]string{"TLS_CLIENT_CA_FILE": "/tmp/ca.pem"}),
			check: func(t *testing.T, settings *tlsSettings) {
				if settings.clientCAFile != "/tmp/ca.pem" {
					t.Fatalf("clientCAFile = %q", settings.clientCAFile)
				}
			},
		},
		{
			name:    "removed client auth setting is rejected",
			env:     mergeTestEnv(base, map[string]string{"TLS_CLIENT_CA_FILE": "/tmp/ca.pem", "TLS_CLIENT_AUTH": "require"}),
			wantErr: true,
		},
		{
			name:    "client auth without tls",
			env:     map[string]string{"TLS_CLIENT_AUTH": "optional"},
			wantErr: true,
		},
		{
			name:    "crl without ca",
			env:     mergeTestEnv(base, map[string]string{"TLS_CLIENT_CRL_FILE": "/tmp/client.crl"}),
			wantErr: true,
		},
		{
			name: "crl with ca",
			env: mergeTestEnv(base, map[string]string{
				"TLS_CLIENT_CA_FILE":  "/tmp/ca.pem",
				"TLS_CLIENT_CRL_FILE": "/tmp/client.crl",
			}),
			check: func(t *testing.T, settings *tlsSettings) {
				if settings.clientCRLFile != "/tmp/client.crl" {
					t.Fatalf("clientCRLFile = %q", settings.clientCRLFile)
				}
			},
		},
		{
			name:    "selftest client cert without key",
			env:     mergeTestEnv(base, map[string]string{"TLS_SELFTEST_CLIENT_CERT_FILE": "/tmp/client.pem"}),
			wantErr: true,
		},
		{
			name: "selftest client pair",
			env: mergeTestEnv(base, map[string]string{
				"TLS_SELFTEST_CLIENT_CERT_FILE": "/tmp/client.pem",
				"TLS_SELFTEST_CLIENT_KEY_FILE":  "/tmp/client-key.pem",
			}),
			check: func(t *testing.T, settings *tlsSettings) {
				if settings.selfTestClientCertFile != "/tmp/client.pem" {
					t.Fatalf("selfTestClientCertFile = %q", settings.selfTestClientCertFile)
				}
			},
		},
		{
			name:    "client ca without tls",
			env:     map[string]string{"TLS_CLIENT_CA_FILE": "/tmp/ca.pem"},
			wantErr: true,
		},
		{
			name:    "min version without tls",
			env:     map[string]string{"TLS_MIN_VERSION": "1.2"},
			wantErr: true,
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			settings, err := loadTLSSettings(func(key string) string { return tc.env[key] })
			if tc.wantErr {
				if err == nil {
					t.Fatalf("loadTLSSettings() = %+v, want error", settings)
				}
				return
			}
			if err != nil {
				t.Fatalf("loadTLSSettings(): %v", err)
			}
			if tc.wantNil {
				if settings != nil {
					t.Fatalf("settings = %+v, want nil", settings)
				}
				return
			}
			if settings == nil {
				t.Fatal("settings = nil, want config")
			}
			if tc.check != nil {
				tc.check(t, settings)
			}
		})
	}
}

func mergeTestEnv(base, extra map[string]string) map[string]string {
	merged := make(map[string]string, len(base)+len(extra))
	for key, value := range base {
		merged[key] = value
	}
	for key, value := range extra {
		merged[key] = value
	}
	return merged
}

func TestParseCRLBundle(t *testing.T) {
	pki := newTestPKI(t)
	now := time.Now()
	caCerts := []*x509.Certificate{pki.ca.cert}

	data := testCRLPEM(t, pki.ca, []int64{42}, now.Add(-time.Hour), now.Add(time.Hour))
	states, err := parseCRLBundle(data, caCerts, now)
	if err != nil {
		t.Fatalf("parseCRLBundle: %v", err)
	}
	state := onlyCRLState(t, states)
	if err := state.check(pki.revoked.cert, now); !errors.Is(err, errClientCertRevoked) {
		t.Fatalf("revoked cert check = %v, want errClientCertRevoked", err)
	}
	if err := state.check(pki.client.cert, now); err != nil {
		t.Fatalf("valid cert check = %v, want nil", err)
	}

	// DER input is accepted.
	block, _ := pem.Decode(data)
	if _, err := parseCRLBundle(block.Bytes, caCerts, now); err != nil {
		t.Fatalf("parseCRLBundle(DER): %v", err)
	}

	// Expired CRL parses; check fails per issuer.
	expired := testCRLPEM(t, pki.ca, []int64{42}, now.Add(-2*time.Hour), now.Add(-time.Hour))
	states, err = parseCRLBundle(expired, caCerts, now)
	if err != nil {
		t.Fatalf("parseCRLBundle(expired): %v", err)
	}
	if err := onlyCRLState(t, states).check(pki.revoked.cert, now); !errors.Is(err, errCRLExpired) {
		t.Fatalf("expired CRL check = %v, want errCRLExpired", err)
	}

	// CRL from another CA is rejected.
	otherCA := newTestCA(t)
	if _, err := parseCRLBundle(data, []*x509.Certificate{otherCA.cert}, now); err == nil {
		t.Fatal("CRL from another CA = nil error, want error")
	}

	// Future thisUpdate is rejected.
	future := testCRLPEM(t, pki.ca, nil, now.Add(time.Hour), now.Add(2*time.Hour))
	if _, err := parseCRLBundle(future, caCerts, now); err == nil {
		t.Fatal("future CRL = nil error, want error")
	}
}

func TestParseCRLBundleMultipleIssuers(t *testing.T) {
	caA := newTestCA(t)
	caB := newTestCA(t)
	now := time.Now()
	caCerts := []*x509.Certificate{caA.cert, caB.cert}

	bundle := append(testCRLPEM(t, caA, nil, now.Add(-time.Hour), now.Add(time.Hour)),
		testCRLPEM(t, caB, nil, now.Add(-time.Hour), now.Add(time.Hour))...)
	states, err := parseCRLBundle(bundle, caCerts, now)
	if err != nil {
		t.Fatalf("parseCRLBundle: %v", err)
	}
	if len(states) != 2 {
		t.Fatalf("states = %d, want 2", len(states))
	}
	if _, ok := states[crlIssuerIDOf(caA.cert)]; !ok {
		t.Fatal("bundle is missing the CRL for CA A")
	}
	if _, ok := states[crlIssuerIDOf(caB.cert)]; !ok {
		t.Fatal("bundle is missing the CRL for CA B")
	}

	// Duplicate CRLs for the same issuer are rejected.
	duplicate := append(testCRLPEM(t, caA, nil, now.Add(-time.Hour), now.Add(time.Hour)),
		testCRLPEMWithNumber(t, caA, 2, nil, now.Add(-time.Hour), now.Add(time.Hour))...)
	if _, err := parseCRLBundle(duplicate, []*x509.Certificate{caA.cert}, now); err == nil || !strings.Contains(err.Error(), "duplicate") {
		t.Fatalf("duplicate issuer bundle = %v, want duplicate error", err)
	}

	// A non-CRL PEM block is rejected.
	certPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: caA.der})
	if _, err := parseCRLBundle(certPEM, caCerts, now); err == nil {
		t.Fatal("bundle with a certificate block was accepted")
	}

	// Trailing non-PEM data is rejected.
	trailing := append(testCRLPEM(t, caA, nil, now.Add(-time.Hour), now.Add(time.Hour)), []byte("garbage")...)
	if _, err := parseCRLBundle(trailing, []*x509.Certificate{caA.cert}, now); err == nil {
		t.Fatal("bundle with trailing data was accepted")
	}
}

func onlyCRLState(t *testing.T, states map[crlIssuerID]*crlState) *crlState {
	t.Helper()
	if len(states) != 1 {
		t.Fatalf("states = %d, want 1", len(states))
	}
	for _, state := range states {
		return state
	}
	return nil
}

func TestCRLStoreReloadAndRollback(t *testing.T) {
	pki := newTestPKI(t)
	dir := t.TempDir()
	now := time.Now()
	path := writeTestCRL(t, dir, pki.ca, []int64{42}, now.Add(-time.Hour), now.Add(time.Hour))
	store := newCRLStore(path, []*x509.Certificate{pki.ca.cert}, discardLogger())
	chain := []*x509.Certificate{pki.client.cert, pki.ca.cert}

	if err := store.check(pki.client.cert, chain, now); err != nil {
		t.Fatalf("client before reload = %v, want nil", err)
	}

	// Revoke the second client and increase the CRL number.
	if err := os.WriteFile(path, testCRLPEMWithNumber(t, pki.ca, 2, []int64{42, 43}, now.Add(-time.Hour), now.Add(time.Hour)), 0o600); err != nil {
		t.Fatalf("rewrite CRL: %v", err)
	}
	touchTestFile(t, path)
	if err := store.check(pki.client.cert, chain, now); !errors.Is(err, errClientCertRevoked) {
		t.Fatalf("client after reload = %v, want errClientCertRevoked", err)
	}

	// Same-number, different-content CRL is ignored.
	if err := os.WriteFile(path, testCRLPEMWithNumber(t, pki.ca, 2, nil, now.Add(-time.Hour), now.Add(time.Hour)), 0o600); err != nil {
		t.Fatalf("rewrite CRL: %v", err)
	}
	touchTestFile(t, path)
	if err := store.check(pki.client.cert, chain, now); !errors.Is(err, errClientCertRevoked) {
		t.Fatalf("same-number rollback check = %v, want errClientCertRevoked", err)
	}

	// Metadata-only touch with identical content.
	same := testCRLPEMWithNumber(t, pki.ca, 2, []int64{42, 43}, now.Add(-time.Hour), now.Add(time.Hour))
	if err := os.WriteFile(path, same, 0o600); err != nil {
		t.Fatalf("rewrite CRL: %v", err)
	}
	touchTestFile(t, path)
	if err := store.check(pki.client.cert, chain, now); !errors.Is(err, errClientCertRevoked) {
		t.Fatalf("metadata-only reload check = %v, want errClientCertRevoked", err)
	}

	// A lower number is ignored as well.
	if err := os.WriteFile(path, testCRLPEMWithNumber(t, pki.ca, 1, nil, now.Add(-time.Hour), now.Add(time.Hour)), 0o600); err != nil {
		t.Fatalf("rewrite CRL: %v", err)
	}
	touchTestFile(t, path)
	if err := store.check(pki.client.cert, chain, now); !errors.Is(err, errClientCertRevoked) {
		t.Fatalf("lower-number reload check = %v, want errClientCertRevoked", err)
	}

	// A higher number is accepted and can lift the revocation.
	if err := os.WriteFile(path, testCRLPEMWithNumber(t, pki.ca, 3, nil, now.Add(-time.Hour), now.Add(time.Hour)), 0o600); err != nil {
		t.Fatalf("rewrite CRL: %v", err)
	}
	touchTestFile(t, path)
	if err := store.check(pki.client.cert, chain, now); err != nil {
		t.Fatalf("client after higher-number reload = %v, want nil", err)
	}

	// A broken file fails closed, then recovers after a valid rewrite.
	if err := os.WriteFile(path, []byte("not a CRL"), 0o600); err != nil {
		t.Fatalf("write invalid CRL: %v", err)
	}
	touchTestFile(t, path)
	if err := store.check(pki.client.cert, chain, now); !errors.Is(err, errCRLUnavailable) {
		t.Fatalf("invalid CRL = %v, want errCRLUnavailable", err)
	}
	if err := os.WriteFile(path, testCRLPEMWithNumber(t, pki.ca, 4, nil, now.Add(-time.Hour), now.Add(time.Hour)), 0o600); err != nil {
		t.Fatalf("rewrite CRL: %v", err)
	}
	touchTestFile(t, path)
	if err := store.check(pki.client.cert, chain, now); err != nil {
		t.Fatalf("recovery after invalid CRL: %v", err)
	}

	// A deleted CRL fails closed, then recovers when restored.
	if err := os.Remove(path); err != nil {
		t.Fatalf("remove CRL: %v", err)
	}
	if err := store.check(pki.client.cert, chain, now); !errors.Is(err, errCRLUnavailable) {
		t.Fatalf("missing CRL = %v, want errCRLUnavailable", err)
	}
	if err := os.WriteFile(path, testCRLPEMWithNumber(t, pki.ca, 5, nil, now.Add(-time.Hour), now.Add(time.Hour)), 0o600); err != nil {
		t.Fatalf("restore CRL: %v", err)
	}
	touchTestFile(t, path)
	if err := store.check(pki.client.cert, chain, now); err != nil {
		t.Fatalf("recovery after missing CRL: %v", err)
	}
}

func TestCRLStorePerIssuerIsolation(t *testing.T) {
	caA := newTestCA(t)
	caB := newTestCA(t)
	now := time.Now()
	clientA := caA.issue(t, 51, "client-a", newTestECDSAKey(t), nil, []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth})
	clientB := caB.issue(t, 52, "client-b", newTestECDSAKey(t), nil, []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth})
	chainA := []*x509.Certificate{clientA.cert, caA.cert}
	chainB := []*x509.Certificate{clientB.cert, caB.cert}

	dir := t.TempDir()
	path := filepath.Join(dir, "client.crl")
	writeBundle := func(data []byte) {
		t.Helper()
		if err := os.WriteFile(path, data, 0o600); err != nil {
			t.Fatalf("write CRL bundle: %v", err)
		}
		touchTestFile(t, path)
	}
	bundle := func(numberA, numberB int64, revokedA, revokedB []int64) []byte {
		out := testCRLPEMWithNumber(t, caA, numberA, revokedA, now.Add(-time.Hour), now.Add(time.Hour))
		return append(out, testCRLPEMWithNumber(t, caB, numberB, revokedB, now.Add(-time.Hour), now.Add(time.Hour))...)
	}

	writeBundle(bundle(1, 1, []int64{51}, nil))
	store := newCRLStore(path, []*x509.Certificate{caA.cert, caB.cert}, discardLogger())
	if err := store.check(clientA.cert, chainA, now); !errors.Is(err, errClientCertRevoked) {
		t.Fatalf("client A = %v, want revoked", err)
	}
	if err := store.check(clientB.cert, chainB, now); err != nil {
		t.Fatalf("client B = %v, want nil", err)
	}

	// A same-number rollback for A does not block B.
	writeBundle(bundle(1, 3, nil, []int64{52}))
	if err := store.check(clientA.cert, chainA, now); !errors.Is(err, errClientCertRevoked) {
		t.Fatalf("client A after issuer-B update = %v, want revoked", err)
	}
	if err := store.check(clientB.cert, chainB, now); !errors.Is(err, errClientCertRevoked) {
		t.Fatalf("client B after reload = %v, want revoked", err)
	}

	// Removing issuer A fails its clients closed.
	writeBundle(testCRLPEMWithNumber(t, caB, 4, nil, now.Add(-time.Hour), now.Add(time.Hour)))
	if err := store.check(clientA.cert, chainA, now); !errors.Is(err, errClientCertInvalid) {
		t.Fatalf("client A without CRL = %v, want errClientCertInvalid", err)
	}
	if err := store.check(clientB.cert, chainB, now); err != nil {
		t.Fatalf("client B after issuer A removal = %v, want nil", err)
	}
}

func TestCRLStoreReadiness(t *testing.T) {
	pki := newTestPKI(t)
	dir := t.TempDir()
	now := time.Now()

	validPath := writeTestCRL(t, dir, pki.ca, nil, now.Add(-time.Hour), now.Add(time.Hour))
	valid := newCRLStore(validPath, []*x509.Certificate{pki.ca.cert}, discardLogger())
	if err := valid.readiness(now); err != nil {
		t.Fatalf("readiness with valid CRL = %v, want nil", err)
	}

	expiredPath := writeTestFile(t, dir, "expired.crl", testCRLPEM(t, pki.ca, nil, now.Add(-2*time.Hour), now.Add(-time.Hour)))
	expired := newCRLStore(expiredPath, []*x509.Certificate{pki.ca.cert}, discardLogger())
	if err := expired.readiness(now); !errors.Is(err, errCRLExpired) {
		t.Fatalf("readiness with expired CRL = %v, want errCRLExpired", err)
	}

	missing := newCRLStore(filepath.Join(dir, "missing.crl"), []*x509.Certificate{pki.ca.cert}, discardLogger())
	if err := missing.readiness(now); !errors.Is(err, errCRLUnavailable) {
		t.Fatalf("readiness with missing CRL = %v, want errCRLUnavailable", err)
	}
}

func TestCRLStoreLogsFailuresOnce(t *testing.T) {
	pki := newTestPKI(t)
	var logs syncBuffer
	logger := slog.New(slog.NewJSONHandler(&logs, nil))
	store := newCRLStore(filepath.Join(t.TempDir(), "missing.crl"), []*x509.Certificate{pki.ca.cert}, logger)

	for i := 0; i < 3; i++ {
		if _, err := store.current(time.Now()); !errors.Is(err, errCRLUnavailable) {
			t.Fatalf("missing CRL = %v, want errCRLUnavailable", err)
		}
	}
	if got := strings.Count(logs.String(), `"event":"crl_check_failed"`); got != 1 {
		t.Fatalf("crl_check_failed log count = %d, want 1; logs: %s", got, logs.String())
	}
}

func TestParseCRLRequiresNumber(t *testing.T) {
	// A v2 ECDSA CRL without a crlNumber extension.
	const numberlessCRL = "MIHBMGkCAQEwCgYIKoZIzj0EAwIwFTETMBEGA1UEAwwKaW50ZXJvcCBDQRcNMjYxMjA4MTYxMTM2WhcNMjYxMjEwMTYxMTM2WqAjMCEwHwYDVR0jBBgwFoAUs7ZSiB9IkdvbZhqE+4vfv1lrFXUwCgYIKoZIzj0EAwIDSAAwRQIhAODEDLUER9Tk9v8D0V1uYl3KTvJ/u/wo7Zdnk+0XMtoRAiByJqFtWBjy69PK7NZDWZY0isvv1xbxGQd0qJquYyIr0g=="
	der, err := base64.StdEncoding.DecodeString(numberlessCRL)
	if err != nil {
		t.Fatalf("decode number-less CRL fixture: %v", err)
	}
	if _, err := parseCRLBundle(der, nil, time.Now()); err == nil || !strings.Contains(err.Error(), "CRL number") {
		t.Fatalf("number-less CRL = %v, want CRL number error", err)
	}
}

func TestParseCRLRejectsDeltaExtension(t *testing.T) {
	pki := newTestPKI(t)
	now := time.Now()
	der, err := x509.CreateRevocationList(rand.Reader, &x509.RevocationList{
		Number:     big.NewInt(1),
		ThisUpdate: now.Add(-time.Hour),
		NextUpdate: now.Add(time.Hour),
		ExtraExtensions: []pkix.Extension{{
			Id:       deltaCRLOID,
			Critical: true,
			Value:    []byte{0x02, 0x01, 0x01},
		}},
	}, pki.ca.cert, pki.ca.key)
	if err != nil {
		t.Fatalf("create CRL with delta extension: %v", err)
	}
	if _, err := parseCRLBundle(der, []*x509.Certificate{pki.ca.cert}, now); err == nil {
		t.Fatal("CRL with delta extension was accepted")
	}
}

func TestParseCRLRejectsUnknownCriticalExtension(t *testing.T) {
	pki := newTestPKI(t)
	now := time.Now()
	der, err := x509.CreateRevocationList(rand.Reader, &x509.RevocationList{
		Number:     big.NewInt(1),
		ThisUpdate: now.Add(-time.Hour),
		NextUpdate: now.Add(time.Hour),
		ExtraExtensions: []pkix.Extension{{
			Id:       asn1.ObjectIdentifier{1, 2, 3, 4},
			Critical: true,
			Value:    []byte{0x05, 0x00},
		}},
	}, pki.ca.cert, pki.ca.key)
	if err != nil {
		t.Fatalf("create CRL with unknown critical extension: %v", err)
	}
	if _, err := parseCRLBundle(der, []*x509.Certificate{pki.ca.cert}, now); err == nil {
		t.Fatal("CRL with unknown critical extension was accepted")
	}
}

func TestBuildTLSRuntimeRejectsExpiredCRL(t *testing.T) {
	pki := newTestPKI(t)
	dir := t.TempDir()
	now := time.Now()
	certPath, keyPath := writeTestPair(t, dir, "server", pki.server)
	caPath := writeTestCA(t, dir, pki.ca)
	crlPath := writeTestCRL(t, dir, pki.ca, nil, now.Add(-2*time.Hour), now.Add(-time.Hour))

	_, err := buildTLSRuntime(&tlsSettings{
		certFile:      certPath,
		keyFile:       keyPath,
		minVersion:    tls.VersionTLS13,
		clientCAFile:  caPath,
		clientCRLFile: crlPath,
	}, discardLogger())
	if !errors.Is(err, errCRLExpired) {
		t.Fatalf("buildTLSRuntime with expired CRL = %v, want errCRLExpired", err)
	}
}

func TestCertStoreKeepsPreviousCertificateOnReloadFailure(t *testing.T) {
	pki := newTestPKI(t)
	dir := t.TempDir()
	certPath, keyPath := writeTestPair(t, dir, "server", pki.server)
	store := newCertStore(certPath, keyPath, discardLogger())

	first, err := store.getCertificate(nil)
	if err != nil {
		t.Fatalf("initial load: %v", err)
	}
	if err := os.WriteFile(certPath, []byte("not a certificate"), 0o600); err != nil {
		t.Fatalf("write invalid certificate: %v", err)
	}
	touchTestFile(t, certPath)

	got, err := store.getCertificate(nil)
	if err != nil {
		t.Fatalf("reload with invalid certificate: %v", err)
	}
	if got.Leaf.SerialNumber.Cmp(first.Leaf.SerialNumber) != 0 {
		t.Fatalf("certificate serial changed after failed reload: %s -> %s", first.Leaf.SerialNumber, got.Leaf.SerialNumber)
	}
}

func TestCRLStoreRejectsUncoveredIssuer(t *testing.T) {
	pki := newTestPKI(t)
	otherCA := newTestCA(t)
	now := time.Now()
	dir := t.TempDir()
	path := writeTestCRL(t, dir, pki.ca, nil, now.Add(-time.Hour), now.Add(time.Hour))
	store := newCRLStore(path, []*x509.Certificate{pki.ca.cert}, discardLogger())

	otherLeaf := otherCA.issue(t, 88, "other-client", newTestECDSAKey(t), nil, []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth})
	if err := store.check(otherLeaf.cert, []*x509.Certificate{otherLeaf.cert, otherCA.cert}, now); !errors.Is(err, errClientCertInvalid) {
		t.Fatalf("uncovered issuer check = %v, want errClientCertInvalid", err)
	}
}

func TestValidateServerCertificateRejectsBadEKU(t *testing.T) {
	pki := newTestPKI(t)
	clientOnly := pki.ca.issue(t, 55, "client-only", newTestECDSAKey(t), nil, []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth})
	pair := testPair(t, clientOnly)
	if err := validateServerCertificate(pair, time.Now()); err == nil {
		t.Fatal("client-only certificate accepted as server certificate")
	}
}

func TestSelfTestServerName(t *testing.T) {
	ca := newTestCA(t)
	serverAuth := []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}

	dnsOnly := ca.issueSAN(t, 20, "dns", newTestECDSAKey(t), []string{"feishu.example.com", "*.wild.example.com"}, nil, serverAuth)
	if got, err := selfTestServerName(dnsOnly.cert); err != nil || got != "feishu.example.com" {
		t.Fatalf("dns-only server name = %q, %v; want feishu.example.com", got, err)
	}

	ipOnly := ca.issueSAN(t, 21, "ip", newTestECDSAKey(t), nil, []net.IP{net.ParseIP("10.0.0.5")}, serverAuth)
	if got, err := selfTestServerName(ipOnly.cert); err != nil || got != "10.0.0.5" {
		t.Fatalf("ip-only server name = %q, %v; want 10.0.0.5", got, err)
	}

	wildcardOnly := ca.issueSAN(t, 22, "wild", newTestECDSAKey(t), []string{"*.example.com"}, nil, serverAuth)
	if got, err := selfTestServerName(wildcardOnly.cert); err != nil || got != "self-test.example.com" {
		t.Fatalf("wildcard server name = %q, %v; want self-test.example.com", got, err)
	}

	noSAN := ca.issueSAN(t, 23, "none", newTestECDSAKey(t), nil, nil, serverAuth)
	if _, err := selfTestServerName(noSAN.cert); err == nil {
		t.Fatal("certificate without SAN was accepted for self-test")
	}
}

func TestSelfTestTLSConfigRequiresClientCertWhenMTLS(t *testing.T) {
	pki := newTestPKI(t)
	dir := t.TempDir()
	certPath, keyPath := writeTestPair(t, dir, "server", pki.server)
	caPath := writeTestCA(t, dir, pki.ca)

	settings := &tlsSettings{
		certFile:     certPath,
		keyFile:      keyPath,
		minVersion:   tls.VersionTLS13,
		clientCAFile: caPath,
	}
	if _, err := selfTestTLSConfig(settings); err == nil || !strings.Contains(err.Error(), "TLS_SELFTEST_CLIENT_CERT_FILE") {
		t.Fatalf("selfTestTLSConfig() = %v, want actionable client certificate error", err)
	}

	clientCert, clientKey := writeTestPair(t, dir, "client", pki.client)
	settings.selfTestClientCertFile = clientCert
	settings.selfTestClientKeyFile = clientKey
	config, err := selfTestTLSConfig(settings)
	if err != nil {
		t.Fatalf("selfTestTLSConfig with client cert: %v", err)
	}
	if config.InsecureSkipVerify {
		t.Fatal("self-test TLS config must not skip verification")
	}
	if len(config.Certificates) != 1 {
		t.Fatalf("certificates = %d, want 1", len(config.Certificates))
	}
	if config.ServerName != "127.0.0.1" {
		t.Fatalf("serverName = %q, want 127.0.0.1", config.ServerName)
	}
	if _, err := pki.server.cert.Verify(x509.VerifyOptions{
		Roots:     config.RootCAs,
		DNSName:   config.ServerName,
		KeyUsages: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}); err != nil {
		t.Fatalf("pinned certificate does not verify: %v", err)
	}
	other := newTestPKI(t)
	if _, err := other.server.cert.Verify(x509.VerifyOptions{
		Roots:     config.RootCAs,
		DNSName:   config.ServerName,
		KeyUsages: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}); err == nil {
		t.Fatal("pinned root accepted another server certificate")
	}
	if config.VerifyConnection == nil {
		t.Fatal("self-test TLS config has no pin callback")
	}
	if err := config.VerifyConnection(tls.ConnectionState{PeerCertificates: []*x509.Certificate{pki.server.cert}}); err != nil {
		t.Fatalf("pin callback rejected the expected certificate: %v", err)
	}
	if err := config.VerifyConnection(tls.ConnectionState{PeerCertificates: []*x509.Certificate{other.server.cert}}); err == nil {
		t.Fatal("pin callback accepted another certificate")
	}
}
