package internal

import (
	"context"
	"errors"
	"net/url"
	"sync/atomic"
	"testing"
	"time"

	"github.com/cenkalti/backoff/v4"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"golang.zx2c4.com/wireguard/wgctrl/wgtypes"
	"google.golang.org/grpc/codes"
	gstatus "google.golang.org/grpc/status"

	"github.com/netbirdio/netbird/client/iface"
	"github.com/netbirdio/netbird/client/iface/wgaddr"
	"github.com/netbirdio/netbird/client/internal/netmapcache"
	"github.com/netbirdio/netbird/client/internal/peer"
	"github.com/netbirdio/netbird/client/internal/profilemanager"
	"github.com/netbirdio/netbird/client/system"
	mgm "github.com/netbirdio/netbird/shared/management/client"
	mgmProto "github.com/netbirdio/netbird/shared/management/proto"
	relayClient "github.com/netbirdio/netbird/shared/relay/client"
	signal "github.com/netbirdio/netbird/shared/signal/client"
)

// mockMgmConn adds the connection-state listener to the shared mock client.
type mockMgmConn struct {
	*mgm.MockClient
	listener atomic.Value
}

func (m *mockMgmConn) SetConnStateListener(n mgm.ConnStateNotifier) { m.listener.Store(n) }

func cacheTestLogin() *mgmProto.LoginResponse {
	return &mgmProto.LoginResponse{
		NetbirdConfig: &mgmProto.NetbirdConfig{
			Signal: &mgmProto.HostConfig{Uri: "signal.example.com:443", Protocol: mgmProto.HostConfig_HTTPS},
		},
		PeerConfig: &mgmProto.PeerConfig{Address: "100.64.0.1/16"},
	}
}

func cacheTestSync(serial uint64) *mgmProto.SyncResponse {
	return &mgmProto.SyncResponse{NetworkMap: &mgmProto.NetworkMap{Serial: serial}}
}

func newCacheTestClient(t *testing.T) (*ConnectClient, wgtypes.Key) {
	t.Helper()
	key, err := wgtypes.GeneratePrivateKey()
	require.NoError(t, err)
	u, err := url.Parse("https://api.example.com:443")
	require.NoError(t, err)
	return &ConnectClient{
		config:         &profilemanager.Config{ManagementURL: u},
		statusRecorder: peer.NewRecorder(u.String()),
	}, key
}

// seededCache returns a store holding a valid entry, as left by an earlier run.
func seededCache(t *testing.T, c *ConnectClient, key wgtypes.Key) *netmapcache.Store {
	t.Helper()
	dir := t.TempDir()
	writer, err := netmapcache.New(dir, key, c.config.ManagementURL.String())
	require.NoError(t, err)
	require.NoError(t, writer.RecordLogin(cacheTestLogin()))
	require.NoError(t, writer.RecordSync(cacheTestSync(42)))

	store, err := netmapcache.New(dir, key, c.config.ManagementURL.String())
	require.NoError(t, err)
	return store
}

var (
	errUnreachable = gstatus.Error(codes.FailedPrecondition, "failed connecting to Management Service : connection refused")
	errDenied      = gstatus.Error(codes.PermissionDenied, "peer login has expired")
)

func fastBackoff(ctx context.Context) backoff.BackOff {
	return backoff.WithContext(backoff.NewConstantBackOff(10*time.Millisecond), ctx)
}

func failingDial(err error) func(context.Context) (mgmConn, error) {
	return func(context.Context) (mgmConn, error) { return nil, err }
}

func TestLoginOrStartFromCache_LiveLoginWins(t *testing.T) {
	c, key := newCacheTestClient(t)
	cache := seededCache(t, c, key)
	live := &mockMgmConn{MockClient: &mgm.MockClient{}}

	client, resp, entry, err := c.loginOrStartFromCache(context.Background(), cache, netmapcache.Options{Enabled: true, MaxAge: time.Hour},
		func(context.Context) (mgmConn, error) { return live, nil },
		func(context.Context, mgm.Client) (*mgmProto.LoginResponse, error) { return cacheTestLogin(), nil })
	require.NoError(t, err)
	assert.Same(t, live, client)
	assert.NotNil(t, resp)
	assert.Nil(t, entry, "a reachable Management must not start from the cache")
}

func TestLoginOrStartFromCache_UnreachableUsesCache(t *testing.T) {
	c, key := newCacheTestClient(t)
	cache := seededCache(t, c, key)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	client, resp, entry, err := c.loginOrStartFromCache(ctx, cache, netmapcache.Options{Enabled: true, MaxAge: time.Hour},
		failingDial(errUnreachable),
		func(context.Context, mgm.Client) (*mgmProto.LoginResponse, error) {
			return nil, errors.New("not called")
		})
	require.NoError(t, err)
	require.NotNil(t, entry)
	assert.Equal(t, uint64(42), entry.Sync.GetNetworkMap().GetSerial())
	assert.Equal(t, "100.64.0.1/16", resp.GetPeerConfig().GetAddress())
	d, ok := client.(*deferredMgmClient)
	require.True(t, ok)
	assert.False(t, d.IsHealthy())
	cancel()
	require.NoError(t, d.Close())
}

func TestLoginOrStartFromCache_NoCacheReturnsError(t *testing.T) {
	c, _ := newCacheTestClient(t)
	_, _, _, err := c.loginOrStartFromCache(context.Background(), nil, netmapcache.Options{},
		failingDial(errUnreachable), nil)
	assert.ErrorIs(t, err, errUnreachable)
}

func TestLoginOrStartFromCache_ExpiredCacheReturnsError(t *testing.T) {
	c, key := newCacheTestClient(t)
	cache := seededCache(t, c, key)
	_, _, entry, err := c.loginOrStartFromCache(context.Background(), cache, netmapcache.Options{Enabled: true, MaxAge: time.Nanosecond},
		failingDial(errUnreachable), nil)
	assert.ErrorIs(t, err, errUnreachable)
	assert.Nil(t, entry)
}

func TestLoginOrStartFromCache_DeniedClearsCache(t *testing.T) {
	c, key := newCacheTestClient(t)
	cache := seededCache(t, c, key)
	live := &mockMgmConn{MockClient: &mgm.MockClient{}}

	_, _, entry, err := c.loginOrStartFromCache(context.Background(), cache, netmapcache.Options{Enabled: true, MaxAge: time.Hour},
		func(context.Context) (mgmConn, error) { return live, nil },
		func(context.Context, mgm.Client) (*mgmProto.LoginResponse, error) { return nil, errDenied })
	assert.Equal(t, codes.PermissionDenied, gstatus.Code(err))
	assert.Nil(t, entry)

	_, lerr := cache.Load(time.Hour)
	assert.ErrorIs(t, lerr, netmapcache.ErrNotFound, "a rejected peer must lose its cache")
}

func TestDeferredClient_SyncWaitsForGateAndLogin(t *testing.T) {
	var syncs atomic.Int32
	live := &mockMgmConn{MockClient: &mgm.MockClient{
		SyncFunc: func(context.Context, func(context.Context) *system.Info, func(*mgmProto.SyncResponse) error) error {
			syncs.Add(1)
			return nil
		},
	}}
	var dials atomic.Int32
	loggedIn := make(chan struct{})
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	d := newDeferredMgmClient(ctx, "api.example.com:443", time.Now().Add(time.Hour), deferredMgmHooks{
		dial: func(context.Context) (mgmConn, error) {
			if dials.Add(1) < 3 {
				return nil, errUnreachable
			}
			return live, nil
		},
		login:      func(context.Context, mgm.Client) (*mgmProto.LoginResponse, error) { return cacheTestLogin(), nil },
		onLogin:    func(*mgmProto.LoginResponse) { close(loggedIn) },
		newBackoff: fastBackoff,
	})

	syncDone := make(chan error, 1)
	go func() { syncDone <- d.Sync(ctx, nil, nil) }()

	select {
	case <-loggedIn:
	case <-time.After(5 * time.Second):
		t.Fatal("deferred client never logged in")
	}
	select {
	case err := <-syncDone:
		t.Fatalf("Sync must wait until the cached map is applied, returned %v", err)
	case <-time.After(100 * time.Millisecond):
	}

	d.allowSync()
	select {
	case err := <-syncDone:
		require.NoError(t, err)
	case <-time.After(5 * time.Second):
		t.Fatal("Sync did not proceed after allowSync")
	}
	assert.Equal(t, int32(1), syncs.Load())
	assert.GreaterOrEqual(t, dials.Load(), int32(3))
}

func TestDeferredClient_UnavailableBeforeLogin(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	d := newDeferredMgmClient(ctx, "api.example.com:443", time.Now().Add(time.Hour), deferredMgmHooks{
		dial:       failingDial(errUnreachable),
		newBackoff: fastBackoff,
	})

	assert.False(t, d.IsHealthy())
	assert.Equal(t, "api.example.com:443", d.GetServerURL())
	assert.Equal(t, codes.Unavailable, gstatus.Code(d.SyncMeta(nil)))
	_, err := d.Login(nil, nil, nil)
	assert.Equal(t, codes.Unavailable, gstatus.Code(err))

	cancel()
	assert.NoError(t, d.Close())
}

func TestDeferredClient_DeniedEndsSync(t *testing.T) {
	denied := make(chan struct{})
	live := &mockMgmConn{MockClient: &mgm.MockClient{}}
	d := newDeferredMgmClient(context.Background(), "api.example.com:443", time.Now().Add(time.Hour), deferredMgmHooks{
		dial:       func(context.Context) (mgmConn, error) { return live, nil },
		login:      func(context.Context, mgm.Client) (*mgmProto.LoginResponse, error) { return nil, errDenied },
		onDenied:   func(error) { close(denied) },
		newBackoff: fastBackoff,
	})
	d.allowSync()

	select {
	case <-denied:
	case <-time.After(5 * time.Second):
		t.Fatal("onDenied not called")
	}
	// The engine treats a Sync error as "reset the connection": the run loop
	// then logs in again and ends in NeedsLogin.
	err := d.Sync(context.Background(), nil, nil)
	assert.Equal(t, codes.Unavailable, gstatus.Code(err))
	assert.NoError(t, d.Close())
}

func TestDeferredClient_ExpiryEndsSync(t *testing.T) {
	expired := make(chan struct{})
	d := newDeferredMgmClient(context.Background(), "api.example.com:443", time.Now().Add(200*time.Millisecond), deferredMgmHooks{
		dial:       failingDial(errUnreachable),
		onExpired:  func() { close(expired) },
		newBackoff: fastBackoff,
	})
	d.allowSync()

	select {
	case <-expired:
	case <-time.After(5 * time.Second):
		t.Fatal("onExpired not called")
	}
	err := d.Sync(context.Background(), nil, nil)
	assert.Equal(t, codes.Unavailable, gstatus.Code(err))
	assert.NoError(t, d.Close())
}

func TestEngine_LiveSyncsReachTheCacheCachedOnesDoNot(t *testing.T) {
	ctx, cancel := context.WithCancel(CtxInitState(context.Background()))
	t.Cleanup(cancel)
	key, err := wgtypes.GeneratePrivateKey()
	require.NoError(t, err)

	engine := NewEngine(ctx, cancel, &EngineConfig{
		WgIfaceName:  "utun106",
		WgAddr:       wgaddr.MustParseWGAddress("100.64.0.1/24"),
		WgPrivateKey: key,
		WgPort:       33100,
		MTU:          iface.DefaultMTU,
	}, EngineServices{
		SignalClient:   &signal.MockClient{},
		MgmClient:      &mgm.MockClient{},
		RelayManager:   relayClient.NewManager(ctx, nil, key.PublicKey().String(), iface.DefaultMTU),
		StatusRecorder: peer.NewRecorder("https://mgm"),
	}, MobileDependency{})

	dir := t.TempDir()
	const mgmURL = "https://api.example.com:443"
	cache, err := netmapcache.New(dir, key, mgmURL)
	require.NoError(t, err)
	require.NoError(t, cache.RecordLogin(cacheTestLogin()))
	require.NoError(t, cache.RecordSync(cacheTestSync(1)))
	engine.SetNetworkMapCache(cache)

	stunUpdate := func(uri string) *mgmProto.SyncResponse {
		return &mgmProto.SyncResponse{NetbirdConfig: &mgmProto.NetbirdConfig{
			Stuns: []*mgmProto.HostConfig{{Uri: uri}},
		}}
	}
	readStun := func() string {
		r, err := netmapcache.New(dir, key, mgmURL)
		require.NoError(t, err)
		e, err := r.Load(time.Hour)
		require.NoError(t, err)
		return e.Login.GetNetbirdConfig().GetStuns()[0].GetUri()
	}

	require.NoError(t, engine.handleSync(stunUpdate("stun:live.example.com:3478")))
	assert.Equal(t, "stun:live.example.com:3478", readStun(), "a live config-only update must reach the cache")

	require.NoError(t, engine.ApplyCachedSync(stunUpdate("stun:cached.example.com:3478")))
	assert.Equal(t, "stun:live.example.com:3478", readStun(), "applying the cache must not write it back")
}
