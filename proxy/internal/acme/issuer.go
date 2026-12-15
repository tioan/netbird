package acme

import (
	"bytes"
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"errors"
	"fmt"
	"net/http"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	log "github.com/sirupsen/logrus"
	"golang.org/x/crypto/acme"
	"golang.org/x/crypto/acme/autocert"
)

// Cache entry names of autocert's ACME account key. The issuer shares the
// account with autocert, so both register and renew under the same account.
const (
	accountKeyName       = "acme_account+key"
	legacyAccountKeyName = "acme_account.key"
)

// issuer obtains the first certificate of a domain with a key type autocert
// cannot generate (autocert hard-codes ECDSA P-256 and RSA 2048) and stores
// it in autocert's cache format. autocert accepts any ECDSA curve when it
// loads a cached certificate and renews with the key of the current one
// (renewal.go), so the issuer is needed only once per domain.
type issuer struct {
	keyType    KeyType
	cache      autocert.Cache
	directory  string
	eab        *acme.ExternalAccountBinding
	httpClient *http.Client
	logger     *log.Logger

	clientMu sync.Mutex
	client   *acme.Client

	// tryHTTP01 is set once the http-01 handler is installed, as autocert
	// does: tls-alpn-01 is always tried first.
	tryHTTP01 atomic.Bool

	tokensMu   sync.RWMutex
	alpnCerts  map[string]*tls.Certificate // domain -> tls-alpn-01 certificate
	httpTokens map[string][]byte           // challenge path -> key authorization

	readyMu sync.RWMutex
	ready   map[string]struct{} // domains whose cache entry has the right key type
}

func newIssuer(keyType KeyType, cache autocert.Cache, directory string, eab *acme.ExternalAccountBinding, logger *log.Logger) *issuer {
	return &issuer{
		keyType:    keyType,
		cache:      cache,
		directory:  directory,
		eab:        eab,
		logger:     logger,
		alpnCerts:  make(map[string]*tls.Certificate),
		httpTokens: make(map[string][]byte),
		ready:      make(map[string]struct{}),
	}
}

func normalizeName(name string) string {
	return strings.ToLower(strings.TrimSuffix(name, "."))
}

func (is *issuer) markReady(name string) {
	is.readyMu.Lock()
	is.ready[normalizeName(name)] = struct{}{}
	is.readyMu.Unlock()
}

func (is *issuer) forget(name string) {
	is.readyMu.Lock()
	delete(is.ready, normalizeName(name))
	is.readyMu.Unlock()
}

func (is *issuer) isReady(name string) bool {
	is.readyMu.RLock()
	defer is.readyMu.RUnlock()
	_, ok := is.ready[normalizeName(name)]
	return ok
}

func isALPNChallengeHello(hello *tls.ClientHelloInfo) bool {
	return len(hello.SupportedProtos) == 1 && hello.SupportedProtos[0] == acme.ALPNProto
}

// challengeCert returns the tls-alpn-01 certificate of a pending order of
// this issuer, or nil when the hello belongs to autocert or a client.
func (is *issuer) challengeCert(hello *tls.ClientHelloInfo) *tls.Certificate {
	if !isALPNChallengeHello(hello) {
		return nil
	}
	is.tokensMu.RLock()
	defer is.tokensMu.RUnlock()
	return is.alpnCerts[normalizeName(hello.ServerName)]
}

// httpHandler answers the issuer's http-01 challenges and passes all other
// requests to next.
func (is *issuer) httpHandler(next http.Handler) http.Handler {
	is.tryHTTP01.Store(true)
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		is.tokensMu.RLock()
		resp, ok := is.httpTokens[r.URL.Path]
		is.tokensMu.RUnlock()
		if !ok {
			next.ServeHTTP(w, r)
			return
		}
		w.Header().Set("Content-Type", "text/plain")
		_, _ = w.Write(resp)
	})
}

func (is *issuer) challengeTypes() []string {
	types := []string{"tls-alpn-01"}
	if is.tryHTTP01.Load() {
		types = append(types, "http-01")
	}
	return types
}

// obtain orders a certificate for name with a fresh key of the issuer's key
// type and writes it to the cache under the entry autocert reads for
// ECDSA-capable clients.
func (is *issuer) obtain(ctx context.Context, name string) (*tls.Certificate, error) {
	client, err := is.acmeClient(ctx)
	if err != nil {
		return nil, err
	}
	order, err := is.authorize(ctx, client, name)
	if err != nil {
		return nil, err
	}

	key, err := is.keyType.generate()
	if err != nil {
		return nil, fmt.Errorf("generate %s key: %w", is.keyType, err)
	}
	csr, err := x509.CreateCertificateRequest(rand.Reader, &x509.CertificateRequest{
		Subject:  pkix.Name{CommonName: name},
		DNSNames: []string{name},
	}, key)
	if err != nil {
		return nil, fmt.Errorf("create CSR: %w", err)
	}
	der, _, err := client.CreateOrderCert(ctx, order.FinalizeURL, csr, true)
	if err != nil {
		der, err = awaitOrderCert(ctx, client, order.URI, err)
		if err != nil {
			return nil, err
		}
	}
	if len(der) == 0 {
		return nil, errors.New("CA returned an empty certificate chain")
	}
	leaf, err := x509.ParseCertificate(der[0])
	if err != nil {
		return nil, fmt.Errorf("parse issued certificate: %w", err)
	}
	if err := leaf.VerifyHostname(name); err != nil {
		return nil, fmt.Errorf("issued certificate: %w", err)
	}

	cert := &tls.Certificate{Certificate: der, PrivateKey: key, Leaf: leaf}
	if err := is.store(ctx, name, cert); err != nil {
		return nil, err
	}
	return cert, nil
}

// awaitOrderCert covers a CA that finalizes asynchronously and answers the
// finalize request without a Location header (Pebble does): CreateOrderCert
// then has no order URL to poll. The order URL from the new-order response
// is polled instead.
func awaitOrderCert(ctx context.Context, client *acme.Client, orderURL string, finalizeErr error) ([][]byte, error) {
	if orderURL == "" {
		return nil, fmt.Errorf("finalize order: %w", finalizeErr)
	}
	o, err := client.WaitOrder(ctx, orderURL)
	if err != nil {
		return nil, fmt.Errorf("finalize order: %w", errors.Join(finalizeErr, err))
	}
	if o.Status != acme.StatusValid || o.CertURL == "" {
		return nil, fmt.Errorf("finalize order: order %s has status %q: %w", orderURL, o.Status, finalizeErr)
	}
	der, err := client.FetchCert(ctx, o.CertURL, true)
	if err != nil {
		return nil, fmt.Errorf("fetch certificate: %w", err)
	}
	return der, nil
}

// authorize returns a ready order for name, trying each challenge type with
// a new order, as autocert does.
func (is *issuer) authorize(ctx context.Context, client *acme.Client, name string) (*acme.Order, error) {
	var errs []error
	for _, typ := range is.challengeTypes() {
		order, err := is.tryOrder(ctx, client, name, typ)
		if err == nil {
			return order, nil
		}
		is.logger.Debugf("ACME %s for domain %q failed: %v", typ, name, err)
		errs = append(errs, fmt.Errorf("%s: %w", typ, err))
	}
	return nil, fmt.Errorf("authorize domain %q: %w", name, errors.Join(errs...))
}

func (is *issuer) tryOrder(ctx context.Context, client *acme.Client, name, typ string) (order *acme.Order, err error) {
	order, err = client.AuthorizeOrder(ctx, acme.DomainIDs(name))
	if err != nil {
		return nil, fmt.Errorf("new order: %w", err)
	}
	switch order.Status {
	case acme.StatusReady:
		return order, nil
	case acme.StatusPending:
	default:
		return nil, fmt.Errorf("new order has status %q", order.Status)
	}
	defer func(urls []string) {
		if err != nil {
			// Drop pending authorizations to spare the CA's rate limits.
			go deactivateAuthorizations(client, urls)
		}
	}(order.AuthzURLs)

	for _, zurl := range order.AuthzURLs {
		z, err := client.GetAuthorization(ctx, zurl)
		if err != nil {
			return nil, fmt.Errorf("get authorization: %w", err)
		}
		if z.Status != acme.StatusPending {
			continue
		}
		var chal *acme.Challenge
		for _, c := range z.Challenges {
			if c.Type == typ {
				chal = c
				break
			}
		}
		if chal == nil {
			return nil, fmt.Errorf("authorization %s offers no %s challenge", z.URI, typ)
		}
		cleanup, err := is.fulfill(client, chal, name)
		if err != nil {
			return nil, err
		}
		defer cleanup()
		if _, err := client.Accept(ctx, chal); err != nil {
			return nil, fmt.Errorf("accept challenge: %w", err)
		}
		if _, err := client.WaitAuthorization(ctx, z.URI); err != nil {
			return nil, fmt.Errorf("wait for authorization: %w", err)
		}
	}
	orderURL := order.URI
	order, err = client.WaitOrder(ctx, orderURL)
	if err != nil {
		return nil, fmt.Errorf("wait for order: %w", err)
	}
	if order.URI == "" {
		order.URI = orderURL
	}
	return order, nil
}

func deactivateAuthorizations(client *acme.Client, urls []string) {
	ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
	defer cancel()
	for _, u := range urls {
		_ = client.RevokeAuthorization(ctx, u)
	}
}

func (is *issuer) fulfill(client *acme.Client, chal *acme.Challenge, name string) (func(), error) {
	switch chal.Type {
	case "tls-alpn-01":
		cert, err := client.TLSALPN01ChallengeCert(chal.Token, name)
		if err != nil {
			return nil, fmt.Errorf("tls-alpn-01 certificate: %w", err)
		}
		key := normalizeName(name)
		is.tokensMu.Lock()
		is.alpnCerts[key] = &cert
		is.tokensMu.Unlock()
		return func() {
			is.tokensMu.Lock()
			delete(is.alpnCerts, key)
			is.tokensMu.Unlock()
		}, nil
	case "http-01":
		resp, err := client.HTTP01ChallengeResponse(chal.Token)
		if err != nil {
			return nil, fmt.Errorf("http-01 response: %w", err)
		}
		path := client.HTTP01ChallengePath(chal.Token)
		is.tokensMu.Lock()
		is.httpTokens[path] = []byte(resp)
		is.tokensMu.Unlock()
		return func() {
			is.tokensMu.Lock()
			delete(is.httpTokens, path)
			is.tokensMu.Unlock()
		}, nil
	default:
		return nil, fmt.Errorf("unsupported challenge type %q", chal.Type)
	}
}

func (is *issuer) acmeClient(ctx context.Context) (*acme.Client, error) {
	is.clientMu.Lock()
	defer is.clientMu.Unlock()
	if is.client != nil {
		return is.client, nil
	}
	key, err := is.accountKey(ctx)
	if err != nil {
		return nil, fmt.Errorf("ACME account key: %w", err)
	}
	client := &acme.Client{
		DirectoryURL: is.directory,
		Key:          key,
		HTTPClient:   is.httpClient,
		UserAgent:    "netbird-proxy",
	}
	_, err = client.Register(ctx, &acme.Account{ExternalAccountBinding: is.eab}, acme.AcceptTOS)
	var acmeErr *acme.Error
	if err != nil && !errors.Is(err, acme.ErrAccountAlreadyExists) &&
		!(errors.As(err, &acmeErr) && acmeErr.StatusCode == http.StatusConflict) {
		return nil, fmt.Errorf("register ACME account: %w", err)
	}
	is.client = client
	return client, nil
}

// accountKey reads autocert's account key from the cache, or creates one in
// the same place and format, so autocert later uses the same account.
func (is *issuer) accountKey(ctx context.Context) (crypto.Signer, error) {
	data, err := is.cache.Get(ctx, accountKeyName)
	if errors.Is(err, autocert.ErrCacheMiss) {
		data, err = is.cache.Get(ctx, legacyAccountKeyName)
	}
	if errors.Is(err, autocert.ErrCacheMiss) {
		key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
		if err != nil {
			return nil, err
		}
		var buf bytes.Buffer
		if err := encodeECKey(&buf, key); err != nil {
			return nil, err
		}
		if err := is.cache.Put(ctx, accountKeyName, buf.Bytes()); err != nil {
			return nil, err
		}
		return key, nil
	}
	if err != nil {
		return nil, err
	}
	block, _ := pem.Decode(data)
	if block == nil || !strings.Contains(block.Type, "PRIVATE") {
		return nil, errors.New("invalid account key in cache")
	}
	return parsePrivateKey(block.Bytes)
}

// store writes cert in autocert's cache format: the private key PEM block
// followed by the certificate chain.
func (is *issuer) store(ctx context.Context, name string, cert *tls.Certificate) error {
	key, ok := cert.PrivateKey.(*ecdsa.PrivateKey)
	if !ok {
		return fmt.Errorf("unsupported private key type %T", cert.PrivateKey)
	}
	var buf bytes.Buffer
	if err := encodeECKey(&buf, key); err != nil {
		return err
	}
	for _, der := range cert.Certificate {
		if err := pem.Encode(&buf, &pem.Block{Type: "CERTIFICATE", Bytes: der}); err != nil {
			return err
		}
	}
	if err := is.cache.Put(ctx, name, buf.Bytes()); err != nil {
		return fmt.Errorf("store certificate for %q: %w", name, err)
	}
	return nil
}

func encodeECKey(buf *bytes.Buffer, key *ecdsa.PrivateKey) error {
	der, err := x509.MarshalECPrivateKey(key)
	if err != nil {
		return err
	}
	return pem.Encode(buf, &pem.Block{Type: "EC PRIVATE KEY", Bytes: der})
}

func parsePrivateKey(der []byte) (crypto.Signer, error) {
	if key, err := x509.ParsePKCS1PrivateKey(der); err == nil {
		return key, nil
	}
	if key, err := x509.ParsePKCS8PrivateKey(der); err == nil {
		if signer, ok := key.(crypto.Signer); ok {
			return signer, nil
		}
		return nil, errors.New("unsupported PKCS#8 key type")
	}
	if key, err := x509.ParseECPrivateKey(der); err == nil {
		return key, nil
	}
	return nil, errors.New("failed to parse private key")
}
