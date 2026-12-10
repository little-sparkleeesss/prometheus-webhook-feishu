package main

import (
	"bytes"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"strings"
	"time"
)

// selfTestTLSConfig pins the leaf from TLS_CERT_FILE and adds a client
// certificate when mTLS is enabled.
func selfTestTLSConfig(settings *tlsSettings) (*tls.Config, error) {
	if settings == nil {
		return nil, nil
	}

	certPEM, err := readLimitedFile(settings.certFile, maxTLSFileBytes)
	if err != nil {
		return nil, fmt.Errorf("read TLS_CERT_FILE: %w", err)
	}
	expected, err := firstCertificate(certPEM)
	if err != nil {
		return nil, fmt.Errorf("parse TLS_CERT_FILE: %w", err)
	}
	serverName, err := selfTestServerName(expected)
	if err != nil {
		return nil, err
	}

	roots := x509.NewCertPool()
	roots.AddCert(expected)
	config := &tls.Config{
		MinVersion: settings.minVersion,
		RootCAs:    roots,
		ServerName: serverName,
		// Keep the pin exact even if the pinned leaf is itself a CA.
		VerifyConnection: func(state tls.ConnectionState) error {
			if len(state.PeerCertificates) == 0 {
				return errors.New("server presented no certificate")
			}
			if !bytes.Equal(state.PeerCertificates[0].Raw, expected.Raw) {
				return errors.New("server certificate does not match TLS_CERT_FILE")
			}
			return nil
		},
	}

	switch {
	case settings.selfTestClientCertFile != "":
		pair, err := tls.LoadX509KeyPair(settings.selfTestClientCertFile, settings.selfTestClientKeyFile)
		if err != nil {
			return nil, fmt.Errorf("load self-test client certificate: %w", err)
		}
		if err := validateClientCertificate(pair.Leaf, time.Now()); err != nil {
			return nil, fmt.Errorf("self-test client certificate: %w", err)
		}
		config.Certificates = []tls.Certificate{pair}
	case settings.clientCAFile != "":
		pair, err := tls.LoadX509KeyPair(settings.certFile, settings.keyFile)
		if err != nil {
			return nil, fmt.Errorf("load server certificate as self-test client certificate: %w", err)
		}
		if err := validateClientCertificate(pair.Leaf, time.Now()); err != nil {
			return nil, fmt.Errorf("TLS client authentication is enabled but the server certificate cannot be used as a client certificate (%v); set TLS_SELFTEST_CLIENT_CERT_FILE and TLS_SELFTEST_CLIENT_KEY_FILE", err)
		}
		config.Certificates = []tls.Certificate{pair}
	}

	return config, nil
}

// selfTestServerName returns a SAN the pinned certificate is valid for.
func selfTestServerName(leaf *x509.Certificate) (string, error) {
	if leaf == nil {
		return "", errors.New("certificate leaf is missing")
	}
	if err := leaf.VerifyHostname("127.0.0.1"); err == nil {
		return "127.0.0.1", nil
	}
	for _, name := range leaf.DNSNames {
		if name != "" && !strings.HasPrefix(name, "*.") {
			return name, nil
		}
	}
	for _, ip := range leaf.IPAddresses {
		if ip != nil {
			return ip.String(), nil
		}
	}
	for _, name := range leaf.DNSNames {
		if strings.HasPrefix(name, "*.") {
			candidate := "self-test" + strings.TrimPrefix(name, "*")
			if err := leaf.VerifyHostname(candidate); err == nil {
				return candidate, nil
			}
		}
	}
	return "", errors.New("server certificate has no usable SAN for the self-test")
}

func validateClientCertificate(leaf *x509.Certificate, at time.Time) error {
	if leaf == nil {
		return errors.New("certificate leaf is missing")
	}
	if at.Before(leaf.NotBefore) || at.After(leaf.NotAfter) {
		return errors.New("certificate is outside its validity period")
	}
	if len(leaf.ExtKeyUsage) > 0 {
		allowed := false
		for _, usage := range leaf.ExtKeyUsage {
			if usage == x509.ExtKeyUsageClientAuth || usage == x509.ExtKeyUsageAny {
				allowed = true
				break
			}
		}
		if !allowed {
			return errors.New("certificate is not valid for client authentication")
		}
	}
	if leaf.KeyUsage != 0 && leaf.KeyUsage&x509.KeyUsageDigitalSignature == 0 {
		return errors.New("certificate key usage does not allow digital signatures")
	}
	return nil
}
