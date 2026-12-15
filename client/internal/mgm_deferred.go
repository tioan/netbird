package internal

import (
	"context"
	"errors"
	"sync"
	"time"

	"github.com/cenkalti/backoff/v4"
	log "github.com/sirupsen/logrus"
	"google.golang.org/grpc/codes"
	gstatus "google.golang.org/grpc/status"

	"github.com/netbirdio/netbird/client/system"
	mgm "github.com/netbirdio/netbird/shared/management/client"
	"github.com/netbirdio/netbird/shared/management/domain"
	mgmProto "github.com/netbirdio/netbird/shared/management/proto"
)

// errMgmNotConnected is returned by the deferred client for calls that need a
// live Management connection while none has been established yet.
var errMgmNotConnected = gstatus.Error(codes.Unavailable, "management not connected yet, running from the network map cache")

// mgmConn is the part of the gRPC client the connect loop uses.
type mgmConn interface {
	mgm.Client
	SetConnStateListener(notifier mgm.ConnStateNotifier)
}

// deferredMgmHooks are the callbacks of a deferred client.
type deferredMgmHooks struct {
	// dial creates a connected Management client; it is retried until it succeeds.
	dial func(ctx context.Context) (mgmConn, error)
	// login logs in on a freshly dialed client.
	login func(ctx context.Context, c mgm.Client) (*mgmProto.LoginResponse, error)
	// onLogin runs once, after the first successful login.
	onLogin func(resp *mgmProto.LoginResponse)
	// onDenied runs when Management rejects the login (peer removed, login expired).
	onDenied func(err error)
	// onExpired runs when the cache lifetime ends before Management was reached.
	onExpired func()
	// newBackoff paces the reconnect attempts; nil means defaultDeferredBackoff.
	newBackoff func(ctx context.Context) backoff.BackOff
}

func defaultDeferredBackoff(ctx context.Context) backoff.BackOff {
	return backoff.WithContext(&backoff.ExponentialBackOff{
		InitialInterval:     time.Second,
		RandomizationFactor: 0.5,
		Multiplier:          1.7,
		MaxInterval:         30 * time.Second,
		Stop:                backoff.Stop,
		Clock:               backoff.SystemClock,
	}, ctx)
}

// deferredMgmClient stands in for the Management client while the engine runs
// from the network map cache. It dials and logs in from a background goroutine; Sync and
// Job wait for that and then use the real client, so the engine sees the first
// live sync as an ordinary update. Other calls fail with Unavailable until then.
type deferredMgmClient struct {
	ctx       context.Context
	cancel    context.CancelFunc
	serverURL string
	hooks     deferredMgmHooks

	ready chan struct{}
	done  chan struct{}
	// syncGate holds Sync back until the cached map has been applied, so a
	// fast live sync is never overwritten by the older cached one.
	syncGate     chan struct{}
	syncGateOnce sync.Once

	mu       sync.RWMutex
	client   mgmConn
	listener mgm.ConnStateNotifier
}

func newDeferredMgmClient(ctx context.Context, serverURL string, validUntil time.Time, hooks deferredMgmHooks) *deferredMgmClient {
	ctx, cancel := context.WithCancel(ctx)
	d := &deferredMgmClient{
		ctx:       ctx,
		cancel:    cancel,
		serverURL: serverURL,
		hooks:     hooks,
		ready:     make(chan struct{}),
		done:      make(chan struct{}),
		syncGate:  make(chan struct{}),
	}
	if d.hooks.newBackoff == nil {
		d.hooks.newBackoff = defaultDeferredBackoff
	}
	go d.connectLoop(validUntil)
	return d
}

func (d *deferredMgmClient) connectLoop(validUntil time.Time) {
	defer close(d.done)

	expiry := time.NewTimer(time.Until(validUntil))
	defer expiry.Stop()
	expired := make(chan struct{})
	go func() {
		select {
		case <-expiry.C:
			close(expired)
		case <-d.ready:
		case <-d.ctx.Done():
		}
	}()

	operation := func() error {
		select {
		case <-expired:
			return backoff.Permanent(errors.New("network map cache expired"))
		default:
		}
		c, err := d.hooks.dial(d.ctx)
		if err != nil {
			log.Debugf("management still unreachable while running from cache: %v", err)
			return err
		}
		resp, err := d.hooks.login(d.ctx, c)
		if err != nil {
			_ = c.Close()
			if s, ok := gstatus.FromError(err); ok && s.Code() == codes.PermissionDenied {
				return backoff.Permanent(err)
			}
			return err
		}

		d.mu.Lock()
		if d.listener != nil {
			c.SetConnStateListener(d.listener)
		}
		d.client = c
		d.mu.Unlock()

		if d.hooks.onLogin != nil {
			d.hooks.onLogin(resp)
		}
		close(d.ready)
		return nil
	}

	err := backoff.Retry(operation, d.hooks.newBackoff(d.ctx))
	switch {
	case err == nil, d.ctx.Err() != nil:
		return
	case gstatus.Code(err) == codes.PermissionDenied:
		log.Warnf("management rejected the login after a start from cache: %v", err)
		if d.hooks.onDenied != nil {
			d.hooks.onDenied(err)
		}
	default:
		log.Warnf("network map cache expired before management was reached: %v", err)
		if d.hooks.onExpired != nil {
			d.hooks.onExpired()
		}
	}
}

// allowSync lets Sync and Job proceed; call it once the cached map is applied.
func (d *deferredMgmClient) allowSync() {
	d.syncGateOnce.Do(func() { close(d.syncGate) })
}

// live returns the real client once logged in, else nil.
func (d *deferredMgmClient) live() mgmConn {
	d.mu.RLock()
	defer d.mu.RUnlock()
	return d.client
}

// wait blocks until the cached map is applied and the real client is logged
// in, or ctx ends.
func (d *deferredMgmClient) wait(ctx context.Context) (mgmConn, error) {
	select {
	case <-d.syncGate:
	case <-ctx.Done():
		return nil, ctx.Err()
	}
	select {
	case <-d.ready:
		return d.live(), nil
	case <-d.done:
		if c := d.live(); c != nil {
			return c, nil
		}
		return nil, errMgmNotConnected
	case <-ctx.Done():
		return nil, ctx.Err()
	}
}

func (d *deferredMgmClient) SetConnStateListener(notifier mgm.ConnStateNotifier) {
	d.mu.Lock()
	defer d.mu.Unlock()
	d.listener = notifier
	if d.client != nil {
		d.client.SetConnStateListener(notifier)
	}
}

func (d *deferredMgmClient) Close() error {
	d.cancel()
	<-d.done
	if c := d.live(); c != nil {
		return c.Close()
	}
	return nil
}

func (d *deferredMgmClient) Sync(ctx context.Context, getInfo func(ctx context.Context) *system.Info, msgHandler func(msg *mgmProto.SyncResponse) error) error {
	c, err := d.wait(ctx)
	if err != nil {
		// A cancelled context is shutdown, not a failure the engine must act on.
		if ctx.Err() != nil {
			return nil //nolint:nilerr // shutdown, as the gRPC client reports it
		}
		return err
	}
	return c.Sync(ctx, getInfo, msgHandler)
}

func (d *deferredMgmClient) Job(ctx context.Context, msgHandler func(msg *mgmProto.JobRequest) *mgmProto.JobResponse) error {
	c, err := d.wait(ctx)
	if err != nil {
		if ctx.Err() != nil {
			return nil //nolint:nilerr // shutdown, as the gRPC client reports it
		}
		return err
	}
	return c.Job(ctx, msgHandler)
}

func (d *deferredMgmClient) Register(setupKey string, jwtToken string, sysInfo *system.Info, sshKey []byte, dnsLabels domain.List) (*mgmProto.LoginResponse, error) {
	if c := d.live(); c != nil {
		return c.Register(setupKey, jwtToken, sysInfo, sshKey, dnsLabels)
	}
	return nil, errMgmNotConnected
}

func (d *deferredMgmClient) Login(sysInfo *system.Info, sshKey []byte, dnsLabels domain.List) (*mgmProto.LoginResponse, error) {
	if c := d.live(); c != nil {
		return c.Login(sysInfo, sshKey, dnsLabels)
	}
	return nil, errMgmNotConnected
}

func (d *deferredMgmClient) ExtendAuthSession(sysInfo *system.Info, jwtToken string) (*mgmProto.ExtendAuthSessionResponse, error) {
	if c := d.live(); c != nil {
		return c.ExtendAuthSession(sysInfo, jwtToken)
	}
	return nil, errMgmNotConnected
}

func (d *deferredMgmClient) GetDeviceAuthorizationFlow() (*mgmProto.DeviceAuthorizationFlow, error) {
	if c := d.live(); c != nil {
		return c.GetDeviceAuthorizationFlow()
	}
	return nil, errMgmNotConnected
}

func (d *deferredMgmClient) GetPKCEAuthorizationFlow(sessionExtend bool) (*mgmProto.PKCEAuthorizationFlow, error) {
	if c := d.live(); c != nil {
		return c.GetPKCEAuthorizationFlow(sessionExtend)
	}
	return nil, errMgmNotConnected
}

func (d *deferredMgmClient) GetServerURL() string { return d.serverURL }

func (d *deferredMgmClient) IsHealthy() bool {
	c := d.live()
	return c != nil && c.IsHealthy()
}

func (d *deferredMgmClient) HealthCheck() error {
	if c := d.live(); c != nil {
		return c.HealthCheck()
	}
	return errMgmNotConnected
}

func (d *deferredMgmClient) SyncMeta(sysInfo *system.Info) error {
	if c := d.live(); c != nil {
		return c.SyncMeta(sysInfo)
	}
	return errMgmNotConnected
}

func (d *deferredMgmClient) Logout() error {
	if c := d.live(); c != nil {
		return c.Logout()
	}
	return errMgmNotConnected
}

func (d *deferredMgmClient) CreateExpose(ctx context.Context, req mgm.ExposeRequest) (*mgm.ExposeResponse, error) {
	if c := d.live(); c != nil {
		return c.CreateExpose(ctx, req)
	}
	return nil, errMgmNotConnected
}

func (d *deferredMgmClient) RenewExpose(ctx context.Context, domain string) error {
	if c := d.live(); c != nil {
		return c.RenewExpose(ctx, domain)
	}
	return errMgmNotConnected
}

func (d *deferredMgmClient) StopExpose(ctx context.Context, domain string) error {
	if c := d.live(); c != nil {
		return c.StopExpose(ctx, domain)
	}
	return errMgmNotConnected
}
