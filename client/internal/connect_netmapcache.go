package internal

import (
	"context"
	"errors"
	"fmt"
	"path/filepath"
	"time"

	log "github.com/sirupsen/logrus"
	"golang.zx2c4.com/wireguard/wgctrl/wgtypes"
	"google.golang.org/grpc/codes"
	gstatus "google.golang.org/grpc/status"

	"github.com/netbirdio/netbird/client/internal/netmapcache"
	"github.com/netbirdio/netbird/client/internal/profilemanager"
	mgm "github.com/netbirdio/netbird/shared/management/client"
	mgmProto "github.com/netbirdio/netbird/shared/management/proto"
)

// setupNetworkMapCache returns the network map cache for this run, or nil when
// it is disabled or the client keeps no state on disk. Disabling the cache
// removes a file left by an earlier run, so switching it off takes effect at once.
func (c *ConnectClient) setupNetworkMapCache(statePath string, key wgtypes.Key) (*netmapcache.Store, netmapcache.Options) {
	opts := netmapcache.OptionsFromEnv()
	if statePath == "" {
		return nil, opts
	}
	dir := filepath.Dir(statePath)
	if !opts.Enabled {
		if err := netmapcache.Remove(dir); err != nil {
			log.Warnf("failed to remove the network map cache: %v", err)
		}
		return nil, opts
	}
	store, err := netmapcache.New(dir, key, c.config.ManagementURL.String())
	if err != nil {
		log.Warnf("network map cache disabled: %v", err)
		return nil, opts
	}
	log.Infof("network map cache enabled at %s, max age %s", store.Path(), opts.MaxAge)
	return store, opts
}

// loginOrStartFromCache dials and logs in to Management. When that fails for a
// reason other than a rejected login, and the cache holds a valid entry, it
// returns a deferred client that keeps trying in the background together with
// the cached entry, so the caller can start the engine from it.
//
// A rejected login (PermissionDenied: peer removed, blocked or its login
// expired) clears the cache and is returned as is: the cache must never let a
// peer Management refused come up.
func (c *ConnectClient) loginOrStartFromCache(
	ctx context.Context,
	cache *netmapcache.Store,
	opts netmapcache.Options,
	dial func(ctx context.Context) (mgmConn, error),
	login func(ctx context.Context, client mgm.Client) (*mgmProto.LoginResponse, error),
) (mgmConn, *mgmProto.LoginResponse, *netmapcache.Entry, error) {
	client, err := dial(ctx)
	if err == nil {
		var resp *mgmProto.LoginResponse
		resp, err = login(ctx, client)
		if err == nil {
			return client, resp, nil, nil
		}
		if cerr := client.Close(); cerr != nil {
			log.Debugf("failed to close the Management service client: %v", cerr)
		}
		if gstatus.Code(err) == codes.PermissionDenied {
			if cerr := cache.Clear(); cerr != nil {
				log.Warnf("failed to clear the network map cache: %v", cerr)
			}
			return nil, nil, nil, err
		}
	}
	if ctx.Err() != nil || cache == nil {
		return nil, nil, nil, err
	}

	entry, lerr := cache.Load(opts.MaxAge)
	switch {
	case errors.Is(lerr, netmapcache.ErrNotFound):
		return nil, nil, nil, err
	case errors.Is(lerr, netmapcache.ErrInvalid):
		log.Warnf("discarding the network map cache: %v", lerr)
		if cerr := cache.Clear(); cerr != nil {
			log.Warnf("failed to clear the network map cache: %v", cerr)
		}
		return nil, nil, nil, err
	case lerr != nil:
		log.Infof("not starting from the network map cache: %v", lerr)
		return nil, nil, nil, err
	}

	validUntil := entry.ValidUntil(opts.MaxAge)
	log.Warnf("management unreachable (%v); starting from the network map cache saved at %s, valid until %s",
		err, entry.SavedAt.Format(time.RFC3339), validUntil.Format(time.RFC3339))
	if exp, ok := entry.RelayTokenExpiry(); ok && !time.Now().Before(exp) {
		log.Warnf("the cached relay token expired at %s; relayed connections will fail until management is back", exp.Format(time.RFC3339))
	}
	c.statusRecorder.MarkManagementDisconnected(errMgmNotConnected)

	deferred := newDeferredMgmClient(ctx, c.config.ManagementURL.Host, validUntil, deferredMgmHooks{
		dial:  dial,
		login: login,
		onLogin: func(*mgmProto.LoginResponse) {
			log.Infof("management reachable again; the next sync replaces the cached network map")
		},
		onDenied: func(error) {
			if cerr := cache.Clear(); cerr != nil {
				log.Warnf("failed to clear the network map cache: %v", cerr)
			}
		},
	})
	return deferred, entry.Login, entry, nil
}

// applyCachedNetworkMap applies the cached sync response to a started engine
// and then lets the deferred client's Sync through. An entry the engine cannot
// apply is removed, so the next attempt does not trip over it again.
func (c *ConnectClient) applyCachedNetworkMap(engine *Engine, client mgmConn, cache *netmapcache.Store, entry *netmapcache.Entry) error {
	deferred, ok := client.(*deferredMgmClient)
	if !ok {
		return errors.New("start from cache without a deferred management client")
	}
	defer deferred.allowSync()

	if err := engine.ApplyCachedSync(entry.Sync); err != nil {
		if cerr := cache.Clear(); cerr != nil {
			log.Warnf("failed to clear the network map cache: %v", cerr)
		}
		return fmt.Errorf("apply cached network map: %w", err)
	}
	log.Infof("network map applied from the cache (serial %d)", entry.Sync.GetNetworkMap().GetSerial())
	return nil
}

// RemoveNetworkMapCache deletes the daemon's network map cache file. Logout
// calls it: a logged-out peer must not come back up from the cache.
func RemoveNetworkMapCache() error {
	path := profilemanager.NewServiceManager("").GetStatePath()
	if path == "" {
		return nil
	}
	return netmapcache.Remove(filepath.Dir(path))
}
