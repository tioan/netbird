// Package netmapcache persists the last Management login and sync responses so
// the client can bring the mesh up while Management is unreachable.
//
// The cache is off by default. When enabled, every live update from Management
// is written to a single file in the client state directory. On startup, if
// Management cannot be reached, the client may start the engine from that
// file, while it keeps trying to reach Management in the background. The first
// live sync replaces everything taken from the cache.
//
// The file is authenticated with a key derived from the peer's WireGuard
// private key, so a file written for another profile or peer key, or one
// modified on disk, is rejected. It is not encrypted: it holds the same kind of
// data the client keeps in memory (peer list, routes, DNS, short-lived relay
// and TURN credentials), never the private key itself, and it is written with
// the same restricted permissions as the client config, which holds the key.
package netmapcache

import (
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strconv"
	"sync"
	"time"

	log "github.com/sirupsen/logrus"
	"golang.org/x/crypto/hkdf"
	"golang.zx2c4.com/wireguard/wgctrl/wgtypes"
	"google.golang.org/protobuf/proto"

	mgmProto "github.com/netbirdio/netbird/shared/management/proto"
	"github.com/netbirdio/netbird/util"
)

// FileName is the name of the cache file inside the state directory.
const FileName = "netmap-cache.json"

const (
	formatVersion = 1
	hkdfInfo      = "netbird netmap cache v1"
	// maxClockSkew tolerates a saved_at slightly in the future (clock adjusted
	// after the write); anything beyond it means the clock or the file is wrong.
	maxClockSkew = 5 * time.Minute
)

var (
	// ErrNotFound means no cache file exists.
	ErrNotFound = errors.New("no network map cache")
	// ErrInvalid means the file exists but must not be used: wrong peer key,
	// wrong Management URL, tampered, unreadable or of an unknown version.
	ErrInvalid = errors.New("network map cache invalid")
	// ErrExpired means the file is authentic but too old to be used.
	ErrExpired = errors.New("network map cache expired")
)

// Entry is what the cache holds: the last LoginResponse (global config, peer
// config, posture checks) and the last SyncResponse that carried a network map.
type Entry struct {
	SavedAt       time.Time
	ManagementURL string
	Login         *mgmProto.LoginResponse
	Sync          *mgmProto.SyncResponse
}

// ValidUntil returns the moment after which the entry must not be used: the
// earliest of SavedAt+maxAge and the SSO session deadline Management sent.
func (e *Entry) ValidUntil(maxAge time.Duration) time.Time {
	until := e.SavedAt.Add(maxAge)
	if d, ok := e.sessionDeadline(); ok && d.Before(until) {
		until = d
	}
	return until
}

// sessionDeadline returns the latest SSO session deadline known to the entry.
// The sync response wins over the login response because it is newer. A
// zero timestamp means "no expiry" (non-SSO peer) and is not a deadline.
func (e *Entry) sessionDeadline() (time.Time, bool) {
	ts := e.Sync.GetSessionExpiresAt()
	if ts == nil {
		ts = e.Login.GetSessionExpiresAt()
	}
	if ts == nil || (ts.GetSeconds() == 0 && ts.GetNanos() == 0) {
		return time.Time{}, false
	}
	return ts.AsTime(), true
}

// RelayTokenExpiry returns when the cached relay HMAC token stops being
// accepted, if the entry carries one. Management encodes the expiry as a
// decimal Unix timestamp in the token payload. An opaque authToken (newer
// Management) has no expiry the client can read; ok is false then.
func (e *Entry) RelayTokenExpiry() (time.Time, bool) {
	relay := e.Login.GetNetbirdConfig().GetRelay()
	if relay == nil || len(e.Login.GetNetbirdConfig().GetAuthToken()) > 0 {
		return time.Time{}, false
	}
	sec, err := strconv.ParseInt(relay.GetTokenPayload(), 10, 64)
	if err != nil {
		return time.Time{}, false
	}
	return time.Unix(sec, 0), true
}

// file is the on-disk layout: the payload is kept as raw bytes so the MAC is
// computed over exactly what was written.
type file struct {
	Version int    `json:"version"`
	Payload []byte `json:"payload"`
	MAC     []byte `json:"mac"`
}

type payload struct {
	SavedAt       time.Time `json:"saved_at"`
	ManagementURL string    `json:"management_url"`
	PeerKey       string    `json:"peer_key"`
	Login         []byte    `json:"login"`
	Sync          []byte    `json:"sync,omitempty"`
}

// Store reads and writes the cache file for one peer key and Management URL.
// A nil *Store is a disabled cache: every method is a no-op.
// It keeps the merged state of the current session in memory so partial
// updates (a relay token rotation without a network map) can be persisted.
type Store struct {
	path          string
	peerKey       string
	managementURL string
	macKey        []byte
	now           func() time.Time

	mu      sync.Mutex
	current *Entry
}

// New returns a Store for the cache file in dir, bound to the peer's private
// key and the Management URL the profile uses.
func New(dir string, privateKey wgtypes.Key, managementURL string) (*Store, error) {
	if dir == "" {
		return nil, errors.New("netmapcache: no state directory")
	}
	macKey := make([]byte, 32)
	if _, err := io.ReadFull(hkdf.New(sha256.New, privateKey[:], nil, []byte(hkdfInfo)), macKey); err != nil {
		return nil, fmt.Errorf("netmapcache: derive key: %w", err)
	}
	return &Store{
		path:          filepath.Join(dir, FileName),
		peerKey:       privateKey.PublicKey().String(),
		managementURL: managementURL,
		macKey:        macKey,
		now:           time.Now,
	}, nil
}

// Path returns the cache file path.
func (s *Store) Path() string { return s.path }

// RecordLogin stores a fresh LoginResponse. It starts a new session state:
// the previous sync response is kept only until a new one arrives.
func (s *Store) RecordLogin(resp *mgmProto.LoginResponse) error {
	if s == nil || resp == nil {
		return nil
	}
	s.mu.Lock()
	defer s.mu.Unlock()

	login, ok := proto.Clone(resp).(*mgmProto.LoginResponse)
	if !ok {
		return errors.New("netmapcache: clone login response")
	}
	var prevSync *mgmProto.SyncResponse
	if s.current != nil {
		prevSync = s.current.Sync
	}
	s.current = &Entry{Login: login, Sync: prevSync}
	// A login alone is not enough to start from: wait for the first network map.
	if prevSync == nil {
		return nil
	}
	return s.writeLocked()
}

// RecordSync merges a live SyncResponse into the session state and writes the
// file. A response with a network map replaces the cached one; its NetbirdConfig
// (STUN, TURN, relay, signal, flow, auth token) is merged field by field into
// the cached login response, because Management sends partial configs for
// credential rotations.
func (s *Store) RecordSync(resp *mgmProto.SyncResponse) error {
	if s == nil || resp == nil {
		return nil
	}
	s.mu.Lock()
	defer s.mu.Unlock()

	if s.current == nil || s.current.Login == nil {
		// No login seen in this session: nothing consistent to write.
		return nil
	}
	if cfg := resp.GetNetbirdConfig(); cfg != nil {
		if s.current.Login.NetbirdConfig == nil {
			s.current.Login.NetbirdConfig = &mgmProto.NetbirdConfig{}
		}
		mergeNetbirdConfig(s.current.Login.NetbirdConfig, cfg)
	}
	if ts := resp.GetSessionExpiresAt(); ts != nil {
		s.current.Login.SessionExpiresAt = ts
	}
	if resp.GetNetworkMap() != nil || resp.GetNetworkMapEnvelope() != nil {
		clone, ok := proto.Clone(resp).(*mgmProto.SyncResponse)
		if !ok {
			return errors.New("netmapcache: clone sync response")
		}
		s.current.Sync = clone
	}
	if s.current.Sync == nil {
		return nil
	}
	return s.writeLocked()
}

// mergeNetbirdConfig copies every field src sets into dst. Repeated fields
// are replaced, not appended: Management always sends the full list.
func mergeNetbirdConfig(dst, src *mgmProto.NetbirdConfig) {
	if len(src.GetStuns()) > 0 {
		dst.Stuns = src.GetStuns()
	}
	if len(src.GetTurns()) > 0 {
		dst.Turns = src.GetTurns()
	}
	if src.GetSignal() != nil {
		dst.Signal = src.GetSignal()
	}
	if src.GetRelay() != nil {
		dst.Relay = src.GetRelay()
	}
	if src.GetFlow() != nil {
		dst.Flow = src.GetFlow()
	}
	if src.GetMetrics() != nil {
		dst.Metrics = src.GetMetrics()
	}
	// An empty token in a config that carries a relay section means Management
	// withdrew it; keep the cached one only for updates that do not touch relay.
	if len(src.GetAuthToken()) > 0 || src.GetRelay() != nil {
		dst.AuthToken = src.GetAuthToken()
	}
}

func (s *Store) writeLocked() error {
	login, err := proto.Marshal(s.current.Login)
	if err != nil {
		return fmt.Errorf("netmapcache: marshal login: %w", err)
	}
	syncBytes, err := proto.Marshal(s.current.Sync)
	if err != nil {
		return fmt.Errorf("netmapcache: marshal sync: %w", err)
	}
	s.current.SavedAt = s.now().UTC()
	s.current.ManagementURL = s.managementURL
	p, err := json.Marshal(payload{
		SavedAt:       s.current.SavedAt,
		ManagementURL: s.managementURL,
		PeerKey:       s.peerKey,
		Login:         login,
		Sync:          syncBytes,
	})
	if err != nil {
		return fmt.Errorf("netmapcache: marshal payload: %w", err)
	}
	out, err := json.Marshal(file{Version: formatVersion, Payload: p, MAC: s.mac(p)})
	if err != nil {
		return fmt.Errorf("netmapcache: marshal file: %w", err)
	}
	// Same helper and mode (0600, atomic rename) as the client config file.
	if err := util.WriteBytesWithRestrictedPermission(context.Background(), s.path, out); err != nil {
		return fmt.Errorf("netmapcache: write %s: %w", s.path, err)
	}
	log.Debugf("network map cache written to %s (%d bytes)", s.path, len(out))
	return nil
}

func (s *Store) mac(p []byte) []byte {
	h := hmac.New(sha256.New, s.macKey)
	h.Write(p)
	return h.Sum(nil)
}

// Load reads the cache file and returns the entry if it belongs to this peer
// key and Management URL, is authentic and younger than maxAge and the SSO
// session deadline. Callers should Clear the cache on ErrInvalid.
func (s *Store) Load(maxAge time.Duration) (*Entry, error) {
	if s == nil {
		return nil, ErrNotFound
	}
	s.mu.Lock()
	defer s.mu.Unlock()

	if err := checkFileMode(s.path); err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil, ErrNotFound
		}
		return nil, fmt.Errorf("%w: %v", ErrInvalid, err)
	}
	raw, err := os.ReadFile(s.path)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil, ErrNotFound
		}
		return nil, fmt.Errorf("%w: read: %v", ErrInvalid, err)
	}
	var f file
	if err := json.Unmarshal(raw, &f); err != nil {
		return nil, fmt.Errorf("%w: decode: %v", ErrInvalid, err)
	}
	if f.Version != formatVersion {
		return nil, fmt.Errorf("%w: version %d", ErrInvalid, f.Version)
	}
	// The MAC check comes first: nothing in an unauthenticated payload is trusted.
	if !hmac.Equal(f.MAC, s.mac(f.Payload)) {
		return nil, fmt.Errorf("%w: authentication failed (other peer key or modified file)", ErrInvalid)
	}
	var p payload
	if err := json.Unmarshal(f.Payload, &p); err != nil {
		return nil, fmt.Errorf("%w: decode payload: %v", ErrInvalid, err)
	}
	if p.PeerKey != s.peerKey {
		return nil, fmt.Errorf("%w: peer key mismatch", ErrInvalid)
	}
	if p.ManagementURL != s.managementURL {
		return nil, fmt.Errorf("%w: written for Management %q", ErrInvalid, p.ManagementURL)
	}
	now := s.now()
	if p.SavedAt.After(now.Add(maxClockSkew)) {
		return nil, fmt.Errorf("%w: saved in the future (%s)", ErrInvalid, p.SavedAt)
	}

	entry := &Entry{
		SavedAt:       p.SavedAt,
		ManagementURL: p.ManagementURL,
		Login:         &mgmProto.LoginResponse{},
		Sync:          &mgmProto.SyncResponse{},
	}
	if err := proto.Unmarshal(p.Login, entry.Login); err != nil {
		return nil, fmt.Errorf("%w: login response: %v", ErrInvalid, err)
	}
	if err := proto.Unmarshal(p.Sync, entry.Sync); err != nil {
		return nil, fmt.Errorf("%w: sync response: %v", ErrInvalid, err)
	}
	if entry.Login.GetPeerConfig() == nil || entry.Login.GetNetbirdConfig().GetSignal() == nil {
		return nil, fmt.Errorf("%w: login response lacks peer or signal config", ErrInvalid)
	}
	if entry.Sync.GetNetworkMap() == nil && entry.Sync.GetNetworkMapEnvelope() == nil {
		return nil, fmt.Errorf("%w: no network map", ErrInvalid)
	}
	if until := entry.ValidUntil(maxAge); !now.Before(until) {
		return nil, fmt.Errorf("%w: valid until %s", ErrExpired, until.Format(time.RFC3339))
	}
	return entry, nil
}

// Clear removes the cache file and the in-memory session state.
func (s *Store) Clear() error {
	if s == nil {
		return nil
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	s.current = nil
	return Remove(filepath.Dir(s.path))
}

// Remove deletes the cache file in dir, if any. It needs no key, so logout
// and profile removal can call it.
func Remove(dir string) error {
	if dir == "" {
		return nil
	}
	err := os.Remove(filepath.Join(dir, FileName))
	if err != nil && !errors.Is(err, os.ErrNotExist) {
		return fmt.Errorf("netmapcache: remove: %w", err)
	}
	return nil
}
