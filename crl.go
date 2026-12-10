package main

import (
	"bytes"
	"crypto/sha256"
	"crypto/x509"
	"encoding/asn1"
	"encoding/pem"
	"errors"
	"fmt"
	"log/slog"
	"math/big"
	"os"
	"sync"
	"time"
)

const (
	maxCRLFileBytes = 8 << 20
	crlClockSkew    = 5 * time.Minute
	crlExpiryWarn   = 7 * 24 * time.Hour
)

var (
	deltaCRLOID                 = asn1.ObjectIdentifier{2, 5, 29, 27}
	issuingDistributionPointOID = asn1.ObjectIdentifier{2, 5, 29, 28}
	freshestCRLOID              = asn1.ObjectIdentifier{2, 5, 29, 46}
	issuerAltNameOID            = asn1.ObjectIdentifier{2, 5, 29, 18}
	crlNumberOID                = asn1.ObjectIdentifier{2, 5, 29, 20}
	authorityKeyIdentifierOID   = asn1.ObjectIdentifier{2, 5, 29, 35}
)

var (
	errClientCertRequired = errors.New("client certificate required")
	errClientCertInvalid  = errors.New("client certificate is not valid")
	errClientCertRevoked  = errors.New("client certificate is revoked")
	errCRLExpired         = errors.New("client certificate CRL has expired")
	errCRLUnavailable     = errors.New("client certificate CRL is unavailable")
)

// crlIssuerID identifies the CA that issued a client certificate.
type crlIssuerID [32]byte

func crlIssuerIDOf(cert *x509.Certificate) crlIssuerID {
	hash := sha256.New()
	hash.Write(cert.RawSubject)
	hash.Write([]byte{0})
	hash.Write(cert.RawSubjectPublicKeyInfo)
	var id crlIssuerID
	copy(id[:], hash.Sum(nil))
	return id
}

// crlState is a parsed, verified CRL for one issuing CA.
type crlState struct {
	issuerID   crlIssuerID
	issuerName string
	revoked    map[string]struct{}
	number     *big.Int
	digest     [32]byte
	thisUpdate time.Time
	nextUpdate time.Time
}

// directIssuer returns the certificate that directly issued the leaf.
func directIssuer(chain []*x509.Certificate) *x509.Certificate {
	if len(chain) == 0 {
		return nil
	}
	if len(chain) > 1 {
		return chain[1]
	}
	return chain[0]
}

func crlIssuerName(cert *x509.Certificate) string {
	if name := cleanValue(cert.Subject.CommonName); name != "" {
		return truncateRunes(name, maxClusterLogRunes)
	}
	if name := cleanValue(cert.Subject.String()); name != "" {
		return truncateRunes(name, maxClusterLogRunes)
	}
	return "unknown"
}

// parseCRLBundle parses one or more PEM "X509 CRL"/"CRL" blocks, or a single
// DER CRL. Each direct issuer may appear once; delta, indirect, and scoped
// CRLs are rejected. Expiry is checked by the caller.
func parseCRLBundle(data []byte, caCerts []*x509.Certificate, at time.Time) (map[crlIssuerID]*crlState, error) {
	var blocks [][]byte
	rest := data
	sawPEM := false
	for {
		block, next := pem.Decode(rest)
		if block == nil {
			break
		}
		sawPEM = true
		rest = next
		if block.Type != "X509 CRL" && block.Type != "CRL" {
			return nil, fmt.Errorf("unexpected PEM block %q", block.Type)
		}
		blocks = append(blocks, block.Bytes)
	}
	if sawPEM {
		if len(bytes.TrimSpace(rest)) > 0 {
			return nil, errors.New("unexpected data after CRL PEM blocks")
		}
	} else {
		blocks = [][]byte{data}
	}
	if len(blocks) == 0 {
		return nil, errors.New("no CRLs found")
	}

	states := make(map[crlIssuerID]*crlState, len(blocks))
	for _, der := range blocks {
		state, err := parseCRLBlock(der, caCerts, at)
		if err != nil {
			return nil, err
		}
		if _, exists := states[state.issuerID]; exists {
			return nil, fmt.Errorf("duplicate CRL for issuer %q", state.issuerName)
		}
		states[state.issuerID] = state
	}
	return states, nil
}

func parseCRLBlock(der []byte, caCerts []*x509.Certificate, at time.Time) (*crlState, error) {
	list, err := x509.ParseRevocationList(der)
	if err != nil {
		return nil, fmt.Errorf("parse CRL: %w", err)
	}
	if list.Number == nil {
		return nil, errors.New("CRL must contain a CRL number")
	}
	if list.Number.Sign() < 0 {
		return nil, errors.New("CRL number must be non-negative")
	}
	digest := sha256.Sum256(der)
	for _, ext := range list.Extensions {
		if ext.Id.Equal(deltaCRLOID) {
			return nil, errors.New("delta CRLs are not supported")
		}
		if ext.Id.Equal(issuingDistributionPointOID) {
			return nil, errors.New("CRLs with issuingDistributionPoint are not supported")
		}
		if ext.Id.Equal(freshestCRLOID) {
			return nil, errors.New("CRLs advertising delta CRLs are not supported")
		}
		if ext.Critical && !knownCRLExtension(ext.Id) {
			return nil, fmt.Errorf("unsupported critical CRL extension %s", ext.Id)
		}
	}

	issuerFound := false
	var issuer *x509.Certificate
	for _, ca := range caCerts {
		if !bytes.Equal(ca.RawSubject, list.RawIssuer) {
			continue
		}
		if ca.KeyUsage != 0 && ca.KeyUsage&x509.KeyUsageCRLSign == 0 {
			continue
		}
		if err := list.CheckSignatureFrom(ca); err != nil {
			continue
		}
		issuerFound = true
		issuer = ca
		break
	}
	if !issuerFound {
		return nil, errors.New("CRL is not signed by a configured client CA")
	}

	if list.ThisUpdate.IsZero() || list.NextUpdate.IsZero() {
		return nil, errors.New("CRL must contain thisUpdate and nextUpdate")
	}
	if !list.NextUpdate.After(list.ThisUpdate) {
		return nil, errors.New("CRL nextUpdate must be after thisUpdate")
	}
	if at.Add(crlClockSkew).Before(list.ThisUpdate) {
		return nil, fmt.Errorf("CRL thisUpdate %s is in the future", list.ThisUpdate.UTC().Format(time.RFC3339))
	}

	revoked := make(map[string]struct{}, len(list.RevokedCertificateEntries))
	for _, entry := range list.RevokedCertificateEntries {
		if entry.SerialNumber == nil {
			return nil, errors.New("CRL entry is missing a serial number")
		}
		revoked[entry.SerialNumber.Text(16)] = struct{}{}
	}

	return &crlState{
		issuerID:   crlIssuerIDOf(issuer),
		issuerName: crlIssuerName(issuer),
		revoked:    revoked,
		number:     list.Number,
		digest:     digest,
		thisUpdate: list.ThisUpdate,
		nextUpdate: list.NextUpdate,
	}, nil
}

func knownCRLExtension(oid asn1.ObjectIdentifier) bool {
	return oid.Equal(issuerAltNameOID) || oid.Equal(crlNumberOID) || oid.Equal(authorityKeyIdentifierOID)
}

// check reports whether leaf is revoked. The caller selects the CRL by direct
// issuer.
func (s *crlState) check(leaf *x509.Certificate, at time.Time) error {
	if s == nil {
		return nil
	}
	if leaf == nil || leaf.SerialNumber == nil {
		return errClientCertInvalid
	}
	if at.After(s.nextUpdate) {
		return fmt.Errorf("%w: nextUpdate %s", errCRLExpired, s.nextUpdate.UTC().Format(time.RFC3339))
	}
	if at.Add(crlClockSkew).Before(s.thisUpdate) {
		return fmt.Errorf("%w: thisUpdate is in the future", errCRLUnavailable)
	}
	if _, ok := s.revoked[leaf.SerialNumber.Text(16)]; ok {
		return errClientCertRevoked
	}
	return nil
}

type crlStore struct {
	path    string
	caCerts []*x509.Certificate
	logger  *slog.Logger

	mu         sync.Mutex
	modTime    time.Time
	size       int64
	states     map[crlIssuerID]*crlState
	lastErrLog string
}

func newCRLStore(path string, caCerts []*x509.Certificate, logger *slog.Logger) *crlStore {
	return &crlStore{path: path, caCerts: caCerts, logger: logger}
}

// current returns the CRL set, reloading when the file changes. Parse or
// signature failures fail closed; lower numbers keep the previous state.
func (s *crlStore) current(at time.Time) (map[crlIssuerID]*crlState, error) {
	s.mu.Lock()
	defer s.mu.Unlock()

	states, err := s.loadLocked(at)
	if err != nil {
		s.logFailureLocked(err)
		return nil, err
	}
	s.lastErrLog = ""
	return states, nil
}

// check enforces revocation for a verified client certificate. A missing CRL
// for the certificate's direct issuer fails closed.
func (s *crlStore) check(leaf *x509.Certificate, chain []*x509.Certificate, at time.Time) error {
	if s == nil {
		return nil
	}
	states, err := s.current(at)
	if err != nil {
		return err
	}
	issuer := directIssuer(chain)
	if issuer == nil {
		return errClientCertInvalid
	}
	state, ok := states[crlIssuerIDOf(issuer)]
	if !ok {
		return fmt.Errorf("%w: no CRL configured for the client certificate issuer", errClientCertInvalid)
	}
	return state.check(leaf, at)
}

// readiness reports whether every configured CRL is usable.
func (s *crlStore) readiness(at time.Time) error {
	if s == nil {
		return nil
	}
	states, err := s.current(at)
	if err != nil {
		return err
	}
	for _, state := range states {
		if at.After(state.nextUpdate) {
			return fmt.Errorf("%w: issuer %q nextUpdate %s", errCRLExpired, state.issuerName, state.nextUpdate.UTC().Format(time.RFC3339))
		}
		if at.Add(crlClockSkew).Before(state.thisUpdate) {
			return fmt.Errorf("%w: issuer %q thisUpdate is in the future", errCRLUnavailable, state.issuerName)
		}
	}
	return nil
}

// loadLocked reads the file once so metadata and bytes match.
func (s *crlStore) loadLocked(at time.Time) (map[crlIssuerID]*crlState, error) {
	file, err := os.Open(s.path)
	if err != nil {
		return nil, fmt.Errorf("%w: %v", errCRLUnavailable, err)
	}
	defer file.Close()

	info, err := file.Stat()
	if err != nil {
		return nil, fmt.Errorf("%w: %v", errCRLUnavailable, err)
	}
	if s.states != nil && info.ModTime().Equal(s.modTime) && info.Size() == s.size {
		return s.states, nil
	}

	data, err := readLimitedReader(file, maxCRLFileBytes)
	if err != nil {
		return nil, fmt.Errorf("%w: %v", errCRLUnavailable, err)
	}
	fresh, err := parseCRLBundle(data, s.caCerts, at)
	if err != nil {
		return nil, fmt.Errorf("%w: %v", errCRLUnavailable, err)
	}

	loaded := make(map[crlIssuerID]*crlState, len(fresh))
	for id, state := range fresh {
		if previous, ok := s.states[id]; ok {
			comparison := state.number.Cmp(previous.number)
			if comparison < 0 || (comparison == 0 && state.digest != previous.digest) {
				s.logRollbackLocked(previous, state)
				loaded[id] = previous
				continue
			}
			if comparison == 0 {
				// Same number and same content; only the file metadata changed.
				loaded[id] = previous
				continue
			}
		}
		loaded[id] = state
	}
	for id, previous := range s.states {
		if _, ok := fresh[id]; !ok {
			s.logIssuerRemovedLocked(previous)
		}
	}

	s.states = loaded
	s.modTime = info.ModTime()
	s.size = info.Size()
	if s.logger != nil {
		for id, state := range loaded {
			if fresh[id] != state {
				continue
			}
			s.logger.Info("client CRL loaded",
				"event", "crl_loaded",
				"issuer", state.issuerName,
				"number", state.number.String(),
				"next_update", state.nextUpdate.UTC().Format(time.RFC3339),
				"revoked", len(state.revoked),
			)
			if time.Until(state.nextUpdate) < crlExpiryWarn {
				s.logger.Warn("client CRL expires soon",
					"event", "crl_expiry_warning",
					"issuer", state.issuerName,
					"next_update", state.nextUpdate.UTC().Format(time.RFC3339),
				)
			}
		}
	}
	return loaded, nil
}

func (s *crlStore) logRollbackLocked(loaded, incoming *crlState) {
	if s.logger == nil {
		return
	}
	s.logger.Warn("client CRL number did not increase; keeping previously loaded CRL",
		"event", "crl_rollback_ignored",
		"issuer", loaded.issuerName,
		"loaded_number", loaded.number.String(),
		"file_number", incoming.number.String(),
	)
}

func (s *crlStore) logIssuerRemovedLocked(previous *crlState) {
	if s.logger == nil {
		return
	}
	s.logger.Warn("client CRL bundle no longer covers a configured issuer",
		"event", "crl_issuer_removed",
		"issuer", previous.issuerName,
	)
}

func (s *crlStore) logFailureLocked(err error) {
	if s.logger == nil {
		return
	}
	message := err.Error()
	if message == s.lastErrLog {
		return
	}
	s.lastErrLog = message
	s.logger.Warn("client CRL check failed",
		"event", "crl_check_failed",
		"error", truncateRunes(message, maxTLSLogRunes),
	)
}
