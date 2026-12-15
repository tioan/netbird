package acme

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"io"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	log "github.com/sirupsen/logrus"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"golang.org/x/crypto/acme"

	"github.com/netbirdio/netbird/proxy/internal/types"
	"github.com/netbirdio/netbird/shared/management/domain"
)

const keyTypeTestDomain = "p384.example.test"

func TestParseKeyType(t *testing.T) {
	for in, want := range map[string]KeyType{
		"":           KeyTypeECDSAP256,
		"ecdsa-p256": KeyTypeECDSAP256,
		"ecdsa-p384": KeyTypeECDSAP384,
	} {
		got, err := ParseKeyType(in)
		require.NoError(t, err, in)
		assert.Equal(t, want, got, in)
	}
	for _, in := range []string{"rsa2048", "ecdsa-p521", "P384"} {
		_, err := ParseKeyType(in)
		assert.Error(t, err, in)
	}
}

func TestNewManager_KeyType(t *testing.T) {
	mgr, err := NewManager(ManagerConfig{CertDir: t.TempDir(), ACMEURL: "https://acme.example.com/directory"}, nil, nil, nil)
	require.NoError(t, err)
	assert.Equal(t, KeyTypeECDSAP256, mgr.keyType)
	assert.Nil(t, mgr.issuer, "the default key type leaves issuance to autocert")

	mgr, err = NewManager(ManagerConfig{CertDir: t.TempDir(), ACMEURL: "https://acme.example.com/directory", KeyType: KeyTypeECDSAP384}, nil, nil, nil)
	require.NoError(t, err)
	assert.NotNil(t, mgr.issuer)

	_, err = NewManager(ManagerConfig{CertDir: t.TempDir(), KeyType: "rsa4096"}, nil, nil, nil)
	assert.Error(t, err)
}

// fullCA is a minimal RFC 8555 CA that issues certificates. It validates
// tls-alpn-01 for real by connecting to target, and records the public key
// of every CSR it signs.
type fullCA struct {
	t      *testing.T
	srv    *httptest.Server
	target string // proxy address the CA validates against

	caKey  *ecdsa.PrivateKey
	caCert *x509.Certificate

	// asyncFinalize answers finalize with "processing" and no Location
	// header, as Pebble does; the order turns valid on the next poll.
	asyncFinalize bool

	mu         sync.Mutex
	thumbprint string
	orders     map[int]*fakeOrder
	csrKeys    []*ecdsa.PublicKey
	validated  int
}

type fakeOrder struct {
	name      string
	token     string
	status    string // pending, ready, valid
	authz     string // pending, valid
	certChain []byte
}

func newFullCA(t *testing.T) *fullCA {
	t.Helper()
	ca := &fullCA{t: t, orders: make(map[int]*fakeOrder)}

	var err error
	ca.caKey, err = ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)
	tmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{CommonName: "full fake CA"},
		NotBefore:             time.Now().Add(-time.Hour),
		NotAfter:              time.Now().Add(365 * 24 * time.Hour),
		IsCA:                  true,
		BasicConstraintsValid: true,
		KeyUsage:              x509.KeyUsageCertSign,
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &ca.caKey.PublicKey, ca.caKey)
	require.NoError(t, err)
	ca.caCert, err = x509.ParseCertificate(der)
	require.NoError(t, err)

	ca.srv = httptest.NewTLSServer(http.HandlerFunc(ca.serve))
	t.Cleanup(ca.srv.Close)
	return ca
}

func (ca *fullCA) roots() *x509.CertPool {
	pool := x509.NewCertPool()
	pool.AddCert(ca.caCert)
	return pool
}

func (ca *fullCA) csrKeyCurves() []elliptic.Curve {
	ca.mu.Lock()
	defer ca.mu.Unlock()
	curves := make([]elliptic.Curve, len(ca.csrKeys))
	for i, k := range ca.csrKeys {
		curves[i] = k.Curve
	}
	return curves
}

func (ca *fullCA) issued() []*ecdsa.PublicKey {
	ca.mu.Lock()
	defer ca.mu.Unlock()
	return append([]*ecdsa.PublicKey(nil), ca.csrKeys...)
}

type jws struct {
	Protected string `json:"protected"`
	Payload   string `json:"payload"`
}

func decodeB64(t *testing.T, s string) []byte {
	b, err := base64.RawURLEncoding.DecodeString(s)
	require.NoError(t, err)
	return b
}

func (ca *fullCA) serve(w http.ResponseWriter, r *http.Request) {
	base := ca.srv.URL
	w.Header().Set("Replay-Nonce", fmt.Sprintf("n%d", time.Now().UnixNano()))
	if r.URL.Path == "/dir" {
		_ = json.NewEncoder(w).Encode(map[string]any{
			"newNonce":   base + "/nonce",
			"newAccount": base + "/account",
			"newOrder":   base + "/order",
			"revokeCert": base + "/revoke",
			"keyChange":  base + "/key-change",
		})
		return
	}
	if r.URL.Path == "/nonce" {
		w.WriteHeader(http.StatusOK)
		return
	}

	var req jws
	body, _ := io.ReadAll(r.Body)
	_ = json.Unmarshal(body, &req)
	var payload []byte
	if req.Payload != "" {
		payload = decodeB64(ca.t, req.Payload)
	}

	ca.mu.Lock()
	defer ca.mu.Unlock()

	var id int
	switch {
	case r.URL.Path == "/account":
		var hdr struct {
			JWK struct{ Crv, X, Y string } `json:"jwk"`
		}
		_ = json.Unmarshal(decodeB64(ca.t, req.Protected), &hdr)
		if hdr.JWK.X != "" {
			sum := sha256.Sum256([]byte(fmt.Sprintf(`{"crv":"%s","kty":"EC","x":"%s","y":"%s"}`, hdr.JWK.Crv, hdr.JWK.X, hdr.JWK.Y)))
			ca.thumbprint = base64.RawURLEncoding.EncodeToString(sum[:])
		}
		w.Header().Set("Location", base+"/account/1")
		w.WriteHeader(http.StatusCreated)
		_, _ = w.Write([]byte(`{"status":"valid"}`))

	case r.URL.Path == "/order":
		var p struct {
			Identifiers []struct{ Value string } `json:"identifiers"`
		}
		require.NoError(ca.t, json.Unmarshal(payload, &p))
		id = len(ca.orders) + 1
		ca.orders[id] = &fakeOrder{name: p.Identifiers[0].Value, token: fmt.Sprintf("token%d", id), status: "pending", authz: "pending"}
		w.Header().Set("Location", fmt.Sprintf("%s/order/%d", base, id))
		w.WriteHeader(http.StatusCreated)
		ca.writeOrder(w, id)

	case sscan(r.URL.Path, "/order/%d", &id):
		ca.writeOrder(w, id)

	case sscan(r.URL.Path, "/authz/%d", &id):
		o := ca.orders[id]
		_ = json.NewEncoder(w).Encode(map[string]any{
			"status":     o.authz,
			"identifier": map[string]string{"type": "dns", "value": o.name},
			"challenges": []map[string]string{ca.challenge(id)},
		})

	case sscan(r.URL.Path, "/chal/%d", &id):
		o := ca.orders[id]
		if err := ca.validateALPN(o); err != nil {
			ca.t.Logf("fake CA: tls-alpn-01 validation failed: %v", err)
			w.Header().Set("Content-Type", "application/problem+json")
			w.WriteHeader(http.StatusForbidden)
			_, _ = w.Write([]byte(`{"type":"urn:ietf:params:acme:error:unauthorized","detail":"validation failed"}`))
			return
		}
		ca.validated++
		o.authz, o.status = "valid", "ready"
		_ = json.NewEncoder(w).Encode(ca.challenge(id))

	case sscan(r.URL.Path, "/finalize/%d", &id):
		var p struct{ CSR string }
		require.NoError(ca.t, json.Unmarshal(payload, &p))
		csr, err := x509.ParseCertificateRequest(decodeB64(ca.t, p.CSR))
		require.NoError(ca.t, err)
		pub := csr.PublicKey.(*ecdsa.PublicKey)
		ca.csrKeys = append(ca.csrKeys, pub)
		o := ca.orders[id]
		leaf, err := x509.CreateCertificate(rand.Reader, &x509.Certificate{
			SerialNumber: big.NewInt(int64(100 + id)),
			Subject:      pkix.Name{CommonName: o.name},
			DNSNames:     []string{o.name},
			NotBefore:    time.Now().Add(-time.Minute),
			NotAfter:     time.Now().Add(90 * 24 * time.Hour),
			KeyUsage:     x509.KeyUsageDigitalSignature,
			ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		}, ca.caCert, pub, ca.caKey)
		require.NoError(ca.t, err)
		var chain bytes.Buffer
		_ = pem.Encode(&chain, &pem.Block{Type: "CERTIFICATE", Bytes: leaf})
		_ = pem.Encode(&chain, &pem.Block{Type: "CERTIFICATE", Bytes: ca.caCert.Raw})
		o.certChain, o.status = chain.Bytes(), "valid"
		if ca.asyncFinalize {
			o.status = "processing"
			ca.writeOrder(w, id)
			o.status = "valid"
			return
		}
		w.Header().Set("Location", fmt.Sprintf("%s/order/%d", base, id))
		ca.writeOrder(w, id)

	case sscan(r.URL.Path, "/cert/%d", &id):
		w.Header().Set("Content-Type", "application/pem-certificate-chain")
		_, _ = w.Write(ca.orders[id].certChain)

	default:
		w.WriteHeader(http.StatusNotFound)
	}
}

func sscan(path, format string, id *int) bool {
	n, err := fmt.Sscanf(path, format, id)
	return err == nil && n == 1
}

func (ca *fullCA) challenge(id int) map[string]string {
	o := ca.orders[id]
	status := "pending"
	if o.authz == "valid" {
		status = "valid"
	}
	return map[string]string{"type": "tls-alpn-01", "url": fmt.Sprintf("%s/chal/%d", ca.srv.URL, id), "token": o.token, "status": status}
}

func (ca *fullCA) writeOrder(w http.ResponseWriter, id int) {
	o := ca.orders[id]
	resp := map[string]any{
		"status":         o.status,
		"identifiers":    []map[string]string{{"type": "dns", "value": o.name}},
		"authorizations": []string{fmt.Sprintf("%s/authz/%d", ca.srv.URL, id)},
		"finalize":       fmt.Sprintf("%s/finalize/%d", ca.srv.URL, id),
	}
	if o.status == "valid" {
		resp["certificate"] = fmt.Sprintf("%s/cert/%d", ca.srv.URL, id)
	}
	_ = json.NewEncoder(w).Encode(resp)
}

var oidACMEIdentifier = asn1.ObjectIdentifier{1, 3, 6, 1, 5, 5, 7, 1, 31}

// validateALPN performs RFC 8737 validation against the proxy listener.
func (ca *fullCA) validateALPN(o *fakeOrder) error {
	conn, err := tls.Dial("tcp", ca.target, &tls.Config{
		ServerName:         o.name,
		NextProtos:         []string{acme.ALPNProto},
		InsecureSkipVerify: true, //nolint:gosec // challenge certificates are self-signed
	})
	if err != nil {
		return err
	}
	defer conn.Close()
	if conn.ConnectionState().NegotiatedProtocol != acme.ALPNProto {
		return fmt.Errorf("negotiated %q", conn.ConnectionState().NegotiatedProtocol)
	}
	leaf := conn.ConnectionState().PeerCertificates[0]
	want := sha256.Sum256([]byte(o.token + "." + ca.thumbprint))
	for _, ext := range leaf.Extensions {
		if !ext.Id.Equal(oidACMEIdentifier) {
			continue
		}
		var got []byte
		if _, err := asn1.Unmarshal(ext.Value, &got); err != nil {
			return err
		}
		if !bytes.Equal(got, want[:]) {
			return fmt.Errorf("key authorization digest mismatch")
		}
		return nil
	}
	return fmt.Errorf("no acmeIdentifier extension")
}

// startKeyTypeProxy builds a P-384 manager pointed at ca and serves it on a
// loopback listener exactly as server.go configures it.
func startKeyTypeProxy(t *testing.T, ca *fullCA, certDir string) (*Manager, string, *syncBuffer) {
	t.Helper()
	logs := &syncBuffer{}
	logger := log.New()
	logger.SetOutput(logs)
	logger.SetLevel(log.DebugLevel)

	mgr, err := NewManager(ManagerConfig{CertDir: certDir, ACMEURL: ca.srv.URL + "/dir", KeyType: KeyTypeECDSAP384}, nil, logger, nil)
	require.NoError(t, err)
	mgr.Manager.Client.HTTPClient = ca.srv.Client()
	mgr.issuer.httpClient = ca.srv.Client()

	tlsConfig := mgr.TLSConfig()
	tlsConfig.GetCertificate = mgr.GetCertificate
	ln, err := tls.Listen("tcp", "127.0.0.1:0", tlsConfig)
	require.NoError(t, err)
	t.Cleanup(func() { _ = ln.Close() })
	go func() {
		for {
			conn, err := ln.Accept()
			if err != nil {
				return
			}
			go func(c net.Conn) {
				defer c.Close()
				_ = c.(*tls.Conn).Handshake()
			}(conn)
		}
	}()
	ca.target = ln.Addr().String()
	return mgr, ln.Addr().String(), logs
}

// waitReady waits for the domain to become ready and prints the manager's
// logs if it does not.
func waitReady(t *testing.T, mgr *Manager, logs *syncBuffer) {
	t.Helper()
	if !assert.Eventually(t, func() bool { return len(mgr.ReadyDomains()) == 1 }, 10*time.Second, 20*time.Millisecond) {
		t.Fatalf("domain not ready; logs:\n%s", logs.String())
	}
}

func dialLeaf(t *testing.T, addr string, roots *x509.CertPool) (*x509.Certificate, error) {
	t.Helper()
	conn, err := tls.Dial("tcp", addr, &tls.Config{ServerName: keyTypeTestDomain, RootCAs: roots})
	if err != nil {
		return nil, err
	}
	defer conn.Close()
	return conn.ConnectionState().PeerCertificates[0], nil
}

func curveOf(t *testing.T, cert *x509.Certificate) elliptic.Curve {
	t.Helper()
	pub, ok := cert.PublicKey.(*ecdsa.PublicKey)
	require.True(t, ok, "certificate key is %T", cert.PublicKey)
	return pub.Curve
}

// A new domain gets a P-384 certificate through the issuer; autocert then
// serves it from the cache.
func TestKeyTypeP384_IssuesAndServes(t *testing.T) {
	ca := newFullCA(t)
	certDir := t.TempDir()
	mgr, addr, logs := startKeyTypeProxy(t, ca, certDir)

	mgr.AddDomain(domain.Domain(keyTypeTestDomain), types.AccountID("acc"), types.ServiceID("svc"))
	waitReady(t, mgr, logs)

	assert.Equal(t, []elliptic.Curve{elliptic.P384()}, ca.csrKeyCurves(), "exactly one order, with a P-384 CSR")
	assert.Equal(t, 1, ca.validated, "the issuer's tls-alpn-01 certificate was served")

	leaf, err := dialLeaf(t, addr, ca.roots())
	require.NoError(t, err)
	assert.Equal(t, elliptic.P384(), curveOf(t, leaf), "clients are served the P-384 certificate")

	cached, err := mgr.readCertFromDisk(context.Background(), keyTypeTestDomain)
	require.NoError(t, err)
	assert.Equal(t, leaf.Raw, cached.Leaf.Raw, "autocert serves the cache entry the issuer wrote")
	_, err = os.Stat(filepath.Join(certDir, accountKeyName))
	assert.NoError(t, err, "the account key lives where autocert looks for it")
}

// Before the issuer has a certificate, a handshake fails instead of letting
// autocert issue a P-256 certificate on its own.
func TestKeyTypeP384_NoAutocertIssuanceBeforeReady(t *testing.T) {
	ca := newFullCA(t)
	mgr, addr, _ := startKeyTypeProxy(t, ca, t.TempDir())

	// Allow the domain in the host policy without starting the prefetch.
	mgr.mu.Lock()
	mgr.domains[domain.Domain(keyTypeTestDomain)] = &domainInfo{state: domainPending}
	mgr.mu.Unlock()

	_, err := dialLeaf(t, addr, ca.roots())
	assert.Error(t, err, "the handshake must fail while no P-384 certificate exists")
	assert.Empty(t, ca.issued(), "autocert must not order a certificate")
}

// A P-256 certificate left in the cache from before the switch is replaced.
func TestKeyTypeP384_ReplacesCachedP256(t *testing.T) {
	ca := newFullCA(t)
	certDir := t.TempDir()
	writeCachedCert(t, certDir, keyTypeTestDomain, 60*24*time.Hour)
	mgr, addr, logs := startKeyTypeProxy(t, ca, certDir)

	mgr.AddDomain(domain.Domain(keyTypeTestDomain), types.AccountID("acc"), types.ServiceID("svc"))
	waitReady(t, mgr, logs)
	assert.NotContains(t, logs.String(), "already on disk, skipping ACME")

	leaf, err := dialLeaf(t, addr, ca.roots())
	require.NoError(t, err)
	assert.Equal(t, elliptic.P384(), curveOf(t, leaf))
}

// autocert renews a cached P-384 certificate with the same P-384 key.
func TestKeyTypeP384_AutocertRenewalKeepsKey(t *testing.T) {
	ca := newFullCA(t)
	certDir := t.TempDir()
	mgr, _, logs := startKeyTypeProxy(t, ca, certDir)

	// Issue once, then move the cached certificate into its renewal window
	// by re-signing the same key with ten days left.
	mgr.AddDomain(domain.Domain(keyTypeTestDomain), types.AccountID("acc"), types.ServiceID("svc"))
	waitReady(t, mgr, logs)
	first := ca.issued()[0]

	// A second manager on the same cache, as after a restart, loads the
	// cached certificate and lets autocert renew it.
	cached, err := mgr.readCertFromDisk(context.Background(), keyTypeTestDomain)
	require.NoError(t, err)
	agedDER, err := x509.CreateCertificate(rand.Reader, &x509.Certificate{
		SerialNumber: big.NewInt(99),
		Subject:      pkix.Name{CommonName: keyTypeTestDomain},
		DNSNames:     []string{keyTypeTestDomain},
		NotBefore:    time.Now().Add(-80 * 24 * time.Hour),
		NotAfter:     time.Now().Add(10 * 24 * time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}, ca.caCert, first, ca.caKey)
	require.NoError(t, err)
	aged := &tls.Certificate{Certificate: [][]byte{agedDER, ca.caCert.Raw}, PrivateKey: cached.PrivateKey}
	require.NoError(t, mgr.issuer.store(context.Background(), keyTypeTestDomain, aged))

	mgr2, addr2, logs2 := startKeyTypeProxy(t, ca, certDir)
	mgr2.AddDomain(domain.Domain(keyTypeTestDomain), types.AccountID("acc"), types.ServiceID("svc"))
	if !assert.Eventually(t, func() bool { return len(ca.issued()) == 2 }, 10*time.Second, 20*time.Millisecond) {
		t.Fatalf("autocert did not renew; logs:\n%s", logs2.String())
	}
	assert.Contains(t, logs2.String(), "already on disk, skipping ACME")

	renewed := ca.issued()[1]
	assert.True(t, first.Equal(renewed), "autocert renewed with the cached P-384 key")
	require.Eventually(t, func() bool {
		leaf, err := dialLeaf(t, addr2, ca.roots())
		return err == nil && leaf.SerialNumber.Int64() != 99 && strings.EqualFold(leaf.DNSNames[0], keyTypeTestDomain)
	}, 5*time.Second, 50*time.Millisecond, "the renewed certificate is served")
}

// A CA that finalizes asynchronously without a Location header still
// yields a certificate.
func TestKeyTypeP384_AsyncFinalize(t *testing.T) {
	ca := newFullCA(t)
	ca.asyncFinalize = true
	mgr, addr, logs := startKeyTypeProxy(t, ca, t.TempDir())

	mgr.AddDomain(domain.Domain(keyTypeTestDomain), types.AccountID("acc"), types.ServiceID("svc"))
	waitReady(t, mgr, logs)

	leaf, err := dialLeaf(t, addr, ca.roots())
	require.NoError(t, err)
	assert.Equal(t, elliptic.P384(), curveOf(t, leaf))
}
