package main

import (
	"crypto"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/mldsa"
	"crypto/rsa"
	"crypto/tls"
	"crypto/x509"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"os"
	"strconv"
	"strings"
	"sync"
	"time"
)

const (
	maxTLSFileBytes = 1 << 20
	certExpiryWarn  = 30 * 24 * time.Hour
	maxTLSLogRunes  = 512
)

// tlsSettings is the parsed TLS environment; nil means plaintext HTTP.
type tlsSettings struct {
	certFile string
	keyFile  string

	minVersion uint16

	clientCAFile  string
	clientCRLFile string

	selfTestClientCertFile string
	selfTestClientKeyFile  string
}

type tlsRuntime struct {
	config        *tls.Config
	auth          *clientAuth
	certNotAfter  time.Time
	crlIssuers    int
	crlNextUpdate time.Time
}

// loadTLSSettings parses and cross-checks TLS environment variables.
func loadTLSSettings(getenv func(string) string) (*tlsSettings, error) {
	certFile := strings.TrimSpace(getenv("TLS_CERT_FILE"))
	keyFile := strings.TrimSpace(getenv("TLS_KEY_FILE"))
	minVersionRaw := strings.TrimSpace(getenv("TLS_MIN_VERSION"))
	clientCAFile := strings.TrimSpace(getenv("TLS_CLIENT_CA_FILE"))
	clientCRLFile := strings.TrimSpace(getenv("TLS_CLIENT_CRL_FILE"))
	selfTestClientCertFile := strings.TrimSpace(getenv("TLS_SELFTEST_CLIENT_CERT_FILE"))
	selfTestClientKeyFile := strings.TrimSpace(getenv("TLS_SELFTEST_CLIENT_KEY_FILE"))

	if raw := strings.TrimSpace(getenv("TLS_CLIENT_AUTH")); raw != "" {
		return nil, errors.New("TLS_CLIENT_AUTH is not supported; client certificates are required only on /webhook")
	}

	required := false
	if raw := strings.TrimSpace(getenv("TLS_REQUIRED")); raw != "" {
		parsed, err := strconv.ParseBool(raw)
		if err != nil {
			return nil, errors.New("TLS_REQUIRED must be true or false")
		}
		required = parsed
	}

	if (certFile == "") != (keyFile == "") {
		return nil, errors.New("TLS_CERT_FILE and TLS_KEY_FILE must be set together")
	}
	if certFile == "" {
		if required {
			return nil, errors.New("TLS_REQUIRED is true but TLS_CERT_FILE and TLS_KEY_FILE are not set")
		}
		extra := []struct {
			name  string
			value string
		}{
			{"TLS_MIN_VERSION", minVersionRaw},
			{"TLS_CLIENT_CA_FILE", clientCAFile},
			{"TLS_CLIENT_CRL_FILE", clientCRLFile},
			{"TLS_SELFTEST_CLIENT_CERT_FILE", selfTestClientCertFile},
			{"TLS_SELFTEST_CLIENT_KEY_FILE", selfTestClientKeyFile},
		}
		for _, item := range extra {
			if item.value != "" {
				return nil, fmt.Errorf("%s requires TLS_CERT_FILE and TLS_KEY_FILE", item.name)
			}
		}
		return nil, nil
	}

	minVersion, err := parseTLSMinVersion(minVersionRaw)
	if err != nil {
		return nil, err
	}

	if clientCAFile == "" && clientCRLFile != "" {
		return nil, errors.New("TLS_CLIENT_CRL_FILE requires TLS_CLIENT_CA_FILE")
	}
	if (selfTestClientCertFile == "") != (selfTestClientKeyFile == "") {
		return nil, errors.New("TLS_SELFTEST_CLIENT_CERT_FILE and TLS_SELFTEST_CLIENT_KEY_FILE must be set together")
	}

	return &tlsSettings{
		certFile:               certFile,
		keyFile:                keyFile,
		minVersion:             minVersion,
		clientCAFile:           clientCAFile,
		clientCRLFile:          clientCRLFile,
		selfTestClientCertFile: selfTestClientCertFile,
		selfTestClientKeyFile:  selfTestClientKeyFile,
	}, nil
}

func parseTLSMinVersion(raw string) (uint16, error) {
	switch strings.ToUpper(strings.TrimSpace(raw)) {
	case "", "1.3", "TLS13":
		return tls.VersionTLS13, nil
	case "1.2", "TLS12":
		return tls.VersionTLS12, nil
	default:
		return 0, errors.New("TLS_MIN_VERSION must be 1.2 or 1.3")
	}
}

// buildTLSRuntime loads certificate material and builds the server TLS
// configuration.
func buildTLSRuntime(settings *tlsSettings, logger *slog.Logger) (*tlsRuntime, error) {
	if settings == nil {
		return nil, nil
	}

	certStore := newCertStore(settings.certFile, settings.keyFile, logger)
	pair, err := certStore.getCertificate(nil)
	if err != nil {
		return nil, fmt.Errorf("load server certificate: %w", err)
	}

	config := &tls.Config{
		MinVersion:     settings.minVersion,
		GetCertificate: certStore.getCertificate,
	}
	runtime := &tlsRuntime{
		config:       config,
		certNotAfter: pair.Leaf.NotAfter,
	}

	if settings.clientCAFile == "" {
		return runtime, nil
	}

	caBundle, err := loadCABundle(settings.clientCAFile)
	if err != nil {
		return nil, fmt.Errorf("load client CA: %w", err)
	}
	// Verify client certificates when presented; the handler enforces them on
	// non-probe paths.
	config.ClientCAs = caBundle.pool
	config.ClientAuth = tls.VerifyClientCertIfGiven
	auth := &clientAuth{}

	if settings.clientCRLFile != "" {
		now := time.Now()
		store := newCRLStore(settings.clientCRLFile, caBundle.certs, logger)
		states, err := store.current(now)
		if err != nil {
			return nil, fmt.Errorf("load client CRL: %w", err)
		}
		var nextUpdate time.Time
		for _, state := range states {
			// Startup rejects expired CRLs; at runtime expiry is per issuer.
			if now.After(state.nextUpdate) {
				return nil, fmt.Errorf("load client CRL: %w: issuer %q nextUpdate %s",
					errCRLExpired, state.issuerName, state.nextUpdate.UTC().Format(time.RFC3339))
			}
			if nextUpdate.IsZero() || state.nextUpdate.Before(nextUpdate) {
				nextUpdate = state.nextUpdate
			}
		}
		auth.crl = store
		runtime.crlIssuers = len(states)
		runtime.crlNextUpdate = nextUpdate
	}

	config.VerifyConnection = func(state tls.ConnectionState) error {
		return auth.verifyConnection(state, time.Now())
	}
	runtime.auth = auth
	return runtime, nil
}

// clientAuth verifies client certificates and CRL coverage.
type clientAuth struct {
	crl *crlStore
}

func (a *clientAuth) verifyConnection(state tls.ConnectionState, at time.Time) error {
	if a == nil {
		return nil
	}
	if len(state.PeerCertificates) == 0 {
		return nil
	}
	leaf, err := checkVerifiedChain(state.VerifiedChains, at)
	if err != nil {
		return err
	}
	if a.crl == nil {
		return nil
	}
	return a.crl.check(leaf, state.VerifiedChains[0], at)
}

func (a *clientAuth) authorizeRequest(r *http.Request) error {
	if a == nil {
		return nil
	}
	if r.TLS == nil || len(r.TLS.PeerCertificates) == 0 {
		return errClientCertRequired
	}
	at := time.Now()
	leaf, err := checkVerifiedChain(r.TLS.VerifiedChains, at)
	if err != nil {
		return err
	}
	if a.crl == nil {
		return nil
	}
	return a.crl.check(leaf, r.TLS.VerifiedChains[0], at)
}

// readiness reports whether the configured CRL set is usable.
func (a *clientAuth) readiness() error {
	if a == nil || a.crl == nil {
		return nil
	}
	return a.crl.readiness(time.Now())
}

func checkVerifiedChain(chains [][]*x509.Certificate, at time.Time) (*x509.Certificate, error) {
	if len(chains) == 0 || len(chains[0]) == 0 {
		return nil, errClientCertInvalid
	}
	for _, cert := range chains[0] {
		if at.Before(cert.NotBefore) || at.After(cert.NotAfter) {
			return nil, errClientCertInvalid
		}
	}
	return chains[0][0], nil
}

type certStore struct {
	certPath string
	keyPath  string
	logger   *slog.Logger

	mu         sync.Mutex
	certMod    time.Time
	keyMod     time.Time
	certSize   int64
	keySize    int64
	cert       *tls.Certificate
	lastErrLog string
}

func newCertStore(certPath, keyPath string, logger *slog.Logger) *certStore {
	return &certStore{certPath: certPath, keyPath: keyPath, logger: logger}
}

// getCertificate reloads when either file's mtime or size changes. A failed
// reload keeps the previous certificate.
func (s *certStore) getCertificate(*tls.ClientHelloInfo) (*tls.Certificate, error) {
	s.mu.Lock()
	defer s.mu.Unlock()

	certInfo, certErr := os.Stat(s.certPath)
	keyInfo, keyErr := os.Stat(s.keyPath)
	if certErr != nil || keyErr != nil {
		if s.cert != nil {
			s.logWarn("server certificate stat failed, keeping previous certificate", errors.Join(certErr, keyErr))
			return s.cert, nil
		}
		return nil, errors.Join(certErr, keyErr)
	}

	changed := s.cert == nil ||
		!certInfo.ModTime().Equal(s.certMod) || certInfo.Size() != s.certSize ||
		!keyInfo.ModTime().Equal(s.keyMod) || keyInfo.Size() != s.keySize
	if !changed {
		s.lastErrLog = ""
		return s.cert, nil
	}

	if err := s.loadLocked(time.Now()); err != nil {
		if s.cert != nil {
			s.logWarn("server certificate reload failed, keeping previous certificate", err)
			return s.cert, nil
		}
		return nil, err
	}
	s.certMod = certInfo.ModTime()
	s.certSize = certInfo.Size()
	s.keyMod = keyInfo.ModTime()
	s.keySize = keyInfo.Size()
	s.lastErrLog = ""
	if s.logger != nil {
		s.logger.Info("server certificate loaded",
			"event", "certificate_loaded",
			"not_after", s.cert.Leaf.NotAfter.UTC().Format(time.RFC3339),
		)
	}
	return s.cert, nil
}

func (s *certStore) loadLocked(at time.Time) error {
	pair, err := tls.LoadX509KeyPair(s.certPath, s.keyPath)
	if err != nil {
		return err
	}
	if err := validateServerCertificate(pair, at); err != nil {
		return err
	}
	if s.logger != nil && time.Until(pair.Leaf.NotAfter) < certExpiryWarn {
		s.logger.Warn("server certificate expires soon",
			"event", "certificate_expiry_warning",
			"not_after", pair.Leaf.NotAfter.UTC().Format(time.RFC3339),
		)
	}
	s.cert = &pair
	return nil
}

func (s *certStore) logWarn(message string, err error) {
	if s.logger == nil {
		return
	}
	detail := err.Error()
	if detail == s.lastErrLog {
		return
	}
	s.lastErrLog = detail
	s.logger.Warn(message, "event", "certificate_reload_failed", "error", truncateRunes(detail, maxTLSLogRunes))
}

func validateServerCertificate(pair tls.Certificate, at time.Time) error {
	leaf := pair.Leaf
	if leaf == nil {
		return errors.New("certificate leaf is missing")
	}
	if at.Before(leaf.NotBefore) {
		return fmt.Errorf("certificate is not valid before %s", leaf.NotBefore.UTC().Format(time.RFC3339))
	}
	if at.After(leaf.NotAfter) {
		return fmt.Errorf("certificate expired at %s", leaf.NotAfter.UTC().Format(time.RFC3339))
	}
	if len(leaf.ExtKeyUsage) > 0 {
		allowed := false
		for _, usage := range leaf.ExtKeyUsage {
			if usage == x509.ExtKeyUsageServerAuth || usage == x509.ExtKeyUsageAny {
				allowed = true
				break
			}
		}
		if !allowed {
			return errors.New("certificate is not valid for server authentication")
		}
	}
	if leaf.KeyUsage != 0 && leaf.KeyUsage&x509.KeyUsageDigitalSignature == 0 {
		return errors.New("certificate key usage does not allow digital signatures")
	}
	return validatePublicKey(leaf.PublicKey)
}

func validatePublicKey(pub crypto.PublicKey) error {
	switch key := pub.(type) {
	case *rsa.PublicKey:
		if key.N == nil || key.N.BitLen() < 2048 {
			return errors.New("RSA key must be at least 2048 bits")
		}
	case *ecdsa.PublicKey:
		if key.Curve == nil {
			return errors.New("ECDSA key has no curve")
		}
		switch key.Curve.Params().Name {
		case "P-256", "P-384", "P-521":
		default:
			return fmt.Errorf("unsupported ECDSA curve %s", key.Curve.Params().Name)
		}
	case ed25519.PublicKey:
	case *mldsa.PublicKey:
	default:
		return fmt.Errorf("unsupported public key type %T", pub)
	}
	return nil
}

type caBundle struct {
	certs []*x509.Certificate
	pool  *x509.CertPool
}

func loadCABundle(path string) (*caBundle, error) {
	data, err := readLimitedFile(path, maxTLSFileBytes)
	if err != nil {
		return nil, err
	}
	certs, err := parseCertificates(data)
	if err != nil {
		return nil, err
	}
	if len(certs) == 0 {
		return nil, errors.New("no certificates found")
	}

	now := time.Now()
	pool := x509.NewCertPool()
	for _, cert := range certs {
		if !cert.IsCA {
			return nil, fmt.Errorf("certificate %q is not a CA", cert.Subject.CommonName)
		}
		if cert.KeyUsage != 0 && cert.KeyUsage&x509.KeyUsageCertSign == 0 {
			return nil, fmt.Errorf("CA certificate %q cannot sign certificates", cert.Subject.CommonName)
		}
		if now.Before(cert.NotBefore) || now.After(cert.NotAfter) {
			return nil, fmt.Errorf("CA certificate %q is outside its validity period", cert.Subject.CommonName)
		}
		pool.AddCert(cert)
	}
	return &caBundle{certs: certs, pool: pool}, nil
}

func parseCertificates(data []byte) ([]*x509.Certificate, error) {
	var certs []*x509.Certificate
	rest := data
	for {
		block, next := pem.Decode(rest)
		if block == nil {
			break
		}
		rest = next
		if block.Type != "CERTIFICATE" {
			return nil, fmt.Errorf("unexpected PEM block %q", block.Type)
		}
		cert, err := x509.ParseCertificate(block.Bytes)
		if err != nil {
			return nil, err
		}
		certs = append(certs, cert)
	}
	if len(certs) > 0 {
		return certs, nil
	}
	parsed, err := x509.ParseCertificates(data)
	if err != nil {
		return nil, errors.New("no certificates found")
	}
	return parsed, nil
}

func firstCertificate(data []byte) (*x509.Certificate, error) {
	certs, err := parseCertificates(data)
	if err != nil {
		return nil, err
	}
	if len(certs) == 0 {
		return nil, errors.New("no certificates found")
	}
	return certs[0], nil
}

func readLimitedFile(path string, limit int64) ([]byte, error) {
	file, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer file.Close()

	data, err := readLimitedReader(file, limit)
	if err != nil {
		return nil, fmt.Errorf("%s: %w", path, err)
	}
	return data, nil
}

func readLimitedReader(reader io.Reader, limit int64) ([]byte, error) {
	data, err := io.ReadAll(io.LimitReader(reader, limit+1))
	if err != nil {
		return nil, err
	}
	if int64(len(data)) > limit {
		return nil, fmt.Errorf("file is larger than %d bytes", limit)
	}
	return data, nil
}
