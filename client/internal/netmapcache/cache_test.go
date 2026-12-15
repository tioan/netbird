package netmapcache

import (
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"runtime"
	"strconv"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"golang.zx2c4.com/wireguard/wgctrl/wgtypes"
	"google.golang.org/protobuf/types/known/timestamppb"

	mgmProto "github.com/netbirdio/netbird/shared/management/proto"
)

const testMgmURL = "https://api.example.com:443"

func newKey(t *testing.T) wgtypes.Key {
	t.Helper()
	k, err := wgtypes.GeneratePrivateKey()
	require.NoError(t, err)
	return k
}

func newStore(t *testing.T, dir string, key wgtypes.Key, now time.Time) *Store {
	t.Helper()
	s, err := New(dir, key, testMgmURL)
	require.NoError(t, err)
	s.now = func() time.Time { return now }
	return s
}

func testLogin() *mgmProto.LoginResponse {
	return &mgmProto.LoginResponse{
		NetbirdConfig: &mgmProto.NetbirdConfig{
			Signal: &mgmProto.HostConfig{Uri: "signal.example.com:443", Protocol: mgmProto.HostConfig_HTTPS},
			Stuns:  []*mgmProto.HostConfig{{Uri: "stun:stun.example.com:3478"}},
			Turns:  []*mgmProto.ProtectedHostConfig{{HostConfig: &mgmProto.HostConfig{Uri: "turn:turn.example.com:3478"}, User: "u1", Password: "p1"}},
			Relay:  &mgmProto.RelayConfig{Urls: []string{"rels://relay.example.com"}, TokenPayload: "1000", TokenSignature: "sig1"},
		},
		PeerConfig: &mgmProto.PeerConfig{Address: "100.64.0.1/16", Fqdn: "peer.example.com"},
	}
}

func testSync(serial uint64) *mgmProto.SyncResponse {
	return &mgmProto.SyncResponse{
		NetworkMap: &mgmProto.NetworkMap{
			Serial:     serial,
			PeerConfig: &mgmProto.PeerConfig{Address: "100.64.0.1/16"},
			RemotePeers: []*mgmProto.RemotePeerConfig{
				{WgPubKey: "remote", AllowedIps: []string{"100.64.0.2/32"}},
			},
		},
	}
}

func TestRoundTrip(t *testing.T) {
	dir := t.TempDir()
	key := newKey(t)
	now := time.Date(2026, 12, 15, 12, 0, 0, 0, time.UTC)
	s := newStore(t, dir, key, now)

	require.NoError(t, s.RecordLogin(testLogin()))
	_, err := os.Stat(s.Path())
	assert.True(t, errors.Is(err, os.ErrNotExist), "a login alone must not write the cache")

	require.NoError(t, s.RecordSync(testSync(7)))

	if runtime.GOOS != "windows" {
		info, err := os.Stat(s.Path())
		require.NoError(t, err)
		assert.Equal(t, os.FileMode(0o600), info.Mode().Perm())
	}

	// A fresh store (next process start) with the same key reads it back.
	s2 := newStore(t, dir, key, now.Add(time.Hour))
	e, err := s2.Load(DefaultMaxAge)
	require.NoError(t, err)
	assert.Equal(t, now, e.SavedAt)
	assert.Equal(t, uint64(7), e.Sync.GetNetworkMap().GetSerial())
	assert.Equal(t, "100.64.0.1/16", e.Login.GetPeerConfig().GetAddress())
	assert.Equal(t, now.Add(DefaultMaxAge), e.ValidUntil(DefaultMaxAge))
}

func TestRejectsOtherKeyTamperingAndOtherManagement(t *testing.T) {
	dir := t.TempDir()
	key := newKey(t)
	now := time.Now()
	s := newStore(t, dir, key, now)
	require.NoError(t, s.RecordLogin(testLogin()))
	require.NoError(t, s.RecordSync(testSync(1)))

	t.Run("other peer key", func(t *testing.T) {
		_, err := newStore(t, dir, newKey(t), now).Load(DefaultMaxAge)
		assert.ErrorIs(t, err, ErrInvalid)
	})

	t.Run("other management URL", func(t *testing.T) {
		other, err := New(dir, key, "https://other.example.com:443")
		require.NoError(t, err)
		_, err = other.Load(DefaultMaxAge)
		assert.ErrorIs(t, err, ErrInvalid)
	})

	t.Run("modified payload", func(t *testing.T) {
		raw, err := os.ReadFile(s.Path())
		require.NoError(t, err)
		var f file
		require.NoError(t, json.Unmarshal(raw, &f))
		var p payload
		require.NoError(t, json.Unmarshal(f.Payload, &p))
		p.SavedAt = now.Add(-time.Minute) // a forged, but plausible, change
		f.Payload, err = json.Marshal(p)
		require.NoError(t, err)
		out, err := json.Marshal(f)
		require.NoError(t, err)

		tdir := t.TempDir()
		require.NoError(t, os.WriteFile(filepath.Join(tdir, FileName), out, 0o600))
		_, err = newStore(t, tdir, key, now).Load(DefaultMaxAge)
		assert.ErrorIs(t, err, ErrInvalid)
	})

	t.Run("garbage", func(t *testing.T) {
		tdir := t.TempDir()
		require.NoError(t, os.WriteFile(filepath.Join(tdir, FileName), []byte("{not json"), 0o600))
		_, err := newStore(t, tdir, key, now).Load(DefaultMaxAge)
		assert.ErrorIs(t, err, ErrInvalid)
	})
}

func TestRejectsLooseFileMode(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("file mode bits are not the protection on Windows")
	}
	dir := t.TempDir()
	key := newKey(t)
	s := newStore(t, dir, key, time.Now())
	require.NoError(t, s.RecordLogin(testLogin()))
	require.NoError(t, s.RecordSync(testSync(1)))
	require.NoError(t, os.Chmod(s.Path(), 0o644))

	_, err := s.Load(DefaultMaxAge)
	assert.ErrorIs(t, err, ErrInvalid)
}

func TestExpiry(t *testing.T) {
	dir := t.TempDir()
	key := newKey(t)
	saved := time.Date(2026, 12, 15, 12, 0, 0, 0, time.UTC)

	write := func(t *testing.T, login *mgmProto.LoginResponse, sync *mgmProto.SyncResponse) {
		t.Helper()
		s := newStore(t, dir, key, saved)
		require.NoError(t, s.RecordLogin(login))
		require.NoError(t, s.RecordSync(sync))
	}

	t.Run("max age", func(t *testing.T) {
		write(t, testLogin(), testSync(1))
		_, err := newStore(t, dir, key, saved.Add(2*time.Hour)).Load(time.Hour)
		assert.ErrorIs(t, err, ErrExpired)
		_, err = newStore(t, dir, key, saved.Add(30*time.Minute)).Load(time.Hour)
		assert.NoError(t, err)
	})

	t.Run("sso session deadline wins over max age", func(t *testing.T) {
		login := testLogin()
		login.SessionExpiresAt = timestamppb.New(saved.Add(10 * time.Minute))
		write(t, login, testSync(1))
		_, err := newStore(t, dir, key, saved.Add(11*time.Minute)).Load(DefaultMaxAge)
		assert.ErrorIs(t, err, ErrExpired)
	})

	t.Run("newer sync deadline replaces the login one", func(t *testing.T) {
		login := testLogin()
		login.SessionExpiresAt = timestamppb.New(saved.Add(10 * time.Minute))
		sync := testSync(1)
		sync.SessionExpiresAt = timestamppb.New(saved.Add(5 * time.Hour))
		write(t, login, sync)
		e, err := newStore(t, dir, key, saved.Add(time.Hour)).Load(DefaultMaxAge)
		require.NoError(t, err)
		assert.Equal(t, saved.Add(5*time.Hour), e.ValidUntil(DefaultMaxAge))
	})

	t.Run("zero deadline means no session expiry", func(t *testing.T) {
		login := testLogin()
		login.SessionExpiresAt = &timestamppb.Timestamp{}
		write(t, login, testSync(1))
		e, err := newStore(t, dir, key, saved.Add(time.Hour)).Load(DefaultMaxAge)
		require.NoError(t, err)
		assert.Equal(t, saved.Add(DefaultMaxAge), e.ValidUntil(DefaultMaxAge))
	})

	t.Run("saved in the future", func(t *testing.T) {
		write(t, testLogin(), testSync(1))
		_, err := newStore(t, dir, key, saved.Add(-time.Hour)).Load(DefaultMaxAge)
		assert.ErrorIs(t, err, ErrInvalid)
	})
}

func TestCachedStartDoesNotExtendLifetime(t *testing.T) {
	// The engine writes only live syncs; a store that has seen no login in this
	// process (a start from cache) must not rewrite the file either.
	dir := t.TempDir()
	key := newKey(t)
	saved := time.Now().Add(-time.Hour)
	s := newStore(t, dir, key, saved)
	require.NoError(t, s.RecordLogin(testLogin()))
	require.NoError(t, s.RecordSync(testSync(1)))

	s2 := newStore(t, dir, key, time.Now())
	e, err := s2.Load(DefaultMaxAge)
	require.NoError(t, err)
	require.NoError(t, s2.RecordSync(e.Sync))

	e2, err := s2.Load(DefaultMaxAge)
	require.NoError(t, err)
	assert.Equal(t, e.SavedAt, e2.SavedAt)
}

func TestConfigOnlyUpdatesAreMerged(t *testing.T) {
	dir := t.TempDir()
	key := newKey(t)
	now := time.Now()
	s := newStore(t, dir, key, now)
	require.NoError(t, s.RecordLogin(testLogin()))
	require.NoError(t, s.RecordSync(testSync(3)))

	// Relay token rotation: Management sends only the relay section.
	require.NoError(t, s.RecordSync(&mgmProto.SyncResponse{
		NetbirdConfig: &mgmProto.NetbirdConfig{
			Relay: &mgmProto.RelayConfig{Urls: []string{"rels://relay.example.com"}, TokenPayload: "2000", TokenSignature: "sig2"},
		},
	}))

	e, err := newStore(t, dir, key, now).Load(DefaultMaxAge)
	require.NoError(t, err)
	cfg := e.Login.GetNetbirdConfig()
	assert.Equal(t, "2000", cfg.GetRelay().GetTokenPayload())
	assert.Equal(t, "sig2", cfg.GetRelay().GetTokenSignature())
	assert.Equal(t, "u1", cfg.GetTurns()[0].GetUser(), "TURN credentials must survive a relay-only update")
	assert.Equal(t, "signal.example.com:443", cfg.GetSignal().GetUri())
	assert.Equal(t, uint64(3), e.Sync.GetNetworkMap().GetSerial(), "a config-only update keeps the network map")

	exp, ok := e.RelayTokenExpiry()
	require.True(t, ok)
	assert.Equal(t, time.Unix(2000, 0), exp)

	// An opaque auth token makes the expiry unknown.
	require.NoError(t, s.RecordSync(&mgmProto.SyncResponse{
		NetbirdConfig: &mgmProto.NetbirdConfig{Relay: &mgmProto.RelayConfig{Urls: []string{"rels://relay.example.com"}}, AuthToken: []byte("opaque")},
	}))
	e, err = newStore(t, dir, key, now).Load(DefaultMaxAge)
	require.NoError(t, err)
	assert.Equal(t, []byte("opaque"), e.Login.GetNetbirdConfig().GetAuthToken())
	_, ok = e.RelayTokenExpiry()
	assert.False(t, ok)

	// A new network map replaces the old one.
	require.NoError(t, s.RecordSync(testSync(4)))
	e, err = newStore(t, dir, key, now).Load(DefaultMaxAge)
	require.NoError(t, err)
	assert.Equal(t, uint64(4), e.Sync.GetNetworkMap().GetSerial())
}

func TestSyncWithoutLoginIsNotWritten(t *testing.T) {
	dir := t.TempDir()
	s := newStore(t, dir, newKey(t), time.Now())
	require.NoError(t, s.RecordSync(testSync(1)))
	_, err := s.Load(DefaultMaxAge)
	assert.ErrorIs(t, err, ErrNotFound)
}

func TestClearAndRemove(t *testing.T) {
	dir := t.TempDir()
	key := newKey(t)
	s := newStore(t, dir, key, time.Now())
	require.NoError(t, s.RecordLogin(testLogin()))
	require.NoError(t, s.RecordSync(testSync(1)))

	require.NoError(t, s.Clear())
	_, err := s.Load(DefaultMaxAge)
	assert.ErrorIs(t, err, ErrNotFound)
	// After Clear the session state is gone too: a later sync writes nothing.
	require.NoError(t, s.RecordSync(testSync(2)))
	_, err = s.Load(DefaultMaxAge)
	assert.ErrorIs(t, err, ErrNotFound)

	require.NoError(t, s.RecordLogin(testLogin()))
	require.NoError(t, s.RecordSync(testSync(3)))
	require.NoError(t, Remove(dir))
	_, err = s.Load(DefaultMaxAge)
	assert.ErrorIs(t, err, ErrNotFound)
	assert.NoError(t, Remove(dir), "removing a missing file is not an error")
}

func TestNilStoreIsDisabled(t *testing.T) {
	var s *Store
	assert.NoError(t, s.RecordLogin(testLogin()))
	assert.NoError(t, s.RecordSync(testSync(1)))
	assert.NoError(t, s.Clear())
	_, err := s.Load(DefaultMaxAge)
	assert.ErrorIs(t, err, ErrNotFound)
}

func TestParseOptions(t *testing.T) {
	tests := []struct {
		enable, maxAge string
		want           Options
	}{
		{"", "", Options{Enabled: false, MaxAge: DefaultMaxAge}},
		{"true", "", Options{Enabled: true, MaxAge: DefaultMaxAge}},
		{"1", "2h", Options{Enabled: true, MaxAge: 2 * time.Hour}},
		{"false", "2h", Options{Enabled: false, MaxAge: 2 * time.Hour}},
		{"yes", "", Options{Enabled: false, MaxAge: DefaultMaxAge}},
		{"true", "-1h", Options{Enabled: true, MaxAge: DefaultMaxAge}},
		{"true", "bogus", Options{Enabled: true, MaxAge: DefaultMaxAge}},
		{"true", strconv.Itoa(int(MaxMaxAge.Hours())+1) + "h", Options{Enabled: true, MaxAge: MaxMaxAge}},
	}
	for _, tt := range tests {
		t.Run(tt.enable+"/"+tt.maxAge, func(t *testing.T) {
			assert.Equal(t, tt.want, parseOptions(tt.enable, tt.maxAge))
		})
	}
}
