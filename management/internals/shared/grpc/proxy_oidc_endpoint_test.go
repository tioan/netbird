package grpc

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// newDiscoveryServer serves an OIDC discovery document and counts how often
// it is fetched. While fail is set it answers 429, like a rate-limiting
// reverse proxy in front of the IdP.
func newDiscoveryServer(t *testing.T) (srv *httptest.Server, fetches *atomic.Int32, fail *atomic.Bool) {
	t.Helper()
	fetches = &atomic.Int32{}
	fail = &atomic.Bool{}
	srv = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/.well-known/openid-configuration" {
			http.NotFound(w, r)
			return
		}
		fetches.Add(1)
		if fail.Load() {
			http.Error(w, "slow down", http.StatusTooManyRequests)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]string{
			"issuer":                 srv.URL,
			"authorization_endpoint": srv.URL + "/authorize",
			"token_endpoint":         srv.URL + "/token",
			"jwks_uri":               srv.URL + "/keys",
		})
	}))
	t.Cleanup(srv.Close)
	return srv, fetches, fail
}

func TestOIDCEndpoint_CachesDiscovery(t *testing.T) {
	srv, fetches, _ := newDiscoveryServer(t)
	s := &ProxyServiceServer{oidcConfig: ProxyOIDCConfig{Issuer: srv.URL}}

	for i := 0; i < 5; i++ {
		endpoint, err := s.oidcEndpoint(context.Background())
		require.NoError(t, err)
		assert.Equal(t, srv.URL+"/authorize", endpoint.AuthURL)
		assert.Equal(t, srv.URL+"/token", endpoint.TokenURL)
	}
	assert.Equal(t, int32(1), fetches.Load(), "discovery document should be fetched once")
}

func TestOIDCEndpoint_ConcurrentCallersShareOneFetch(t *testing.T) {
	srv, fetches, _ := newDiscoveryServer(t)
	s := &ProxyServiceServer{oidcConfig: ProxyOIDCConfig{Issuer: srv.URL}}

	var wg sync.WaitGroup
	errs := make(chan error, 100)
	for i := 0; i < 100; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			_, err := s.oidcEndpoint(context.Background())
			errs <- err
		}()
	}
	wg.Wait()
	close(errs)
	for err := range errs {
		require.NoError(t, err)
	}
	// singleflight collapses callers that overlap the running fetch; with the
	// cache filled afterwards, later callers never fetch.
	assert.LessOrEqual(t, fetches.Load(), int32(2), "a burst of callers should not fetch per request")
}

func TestOIDCEndpoint_DoesNotCacheErrors(t *testing.T) {
	srv, fetches, fail := newDiscoveryServer(t)
	s := &ProxyServiceServer{oidcConfig: ProxyOIDCConfig{Issuer: srv.URL}}

	fail.Store(true)
	_, err := s.oidcEndpoint(context.Background())
	require.Error(t, err)

	fail.Store(false)
	endpoint, err := s.oidcEndpoint(context.Background())
	require.NoError(t, err)
	assert.Equal(t, srv.URL+"/authorize", endpoint.AuthURL)
	assert.Equal(t, int32(2), fetches.Load())
}

func TestOIDCEndpoint_RefetchesAfterTTL(t *testing.T) {
	srv, fetches, _ := newDiscoveryServer(t)
	s := &ProxyServiceServer{oidcConfig: ProxyOIDCConfig{Issuer: srv.URL}}

	_, err := s.oidcEndpoint(context.Background())
	require.NoError(t, err)

	s.oidcEndpoints.mu.Lock()
	s.oidcEndpoints.fetchedAt = time.Now().Add(-oidcEndpointTTL - time.Second)
	s.oidcEndpoints.mu.Unlock()

	_, err = s.oidcEndpoint(context.Background())
	require.NoError(t, err)
	assert.Equal(t, int32(2), fetches.Load())
}

func TestOIDCEndpoint_CancelledCallerDoesNotPoisonFetch(t *testing.T) {
	srv, _, _ := newDiscoveryServer(t)
	s := &ProxyServiceServer{oidcConfig: ProxyOIDCConfig{Issuer: srv.URL}}

	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	_, err := s.oidcEndpoint(ctx)
	require.NoError(t, err, "the shared fetch is detached from the caller's cancellation")
}
