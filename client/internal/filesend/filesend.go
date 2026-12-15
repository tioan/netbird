// Package filesend is a prototype of peer-to-peer file transfer over the
// NetBird overlay, in the spirit of Tailscale's Taildrop.
//
// A receiving peer opts in by naming an inbox directory. Its daemon then serves
// a small HTTP endpoint on its overlay address (DefaultPort); a sender PUTs a
// file to /v0/put/<name>. Who may send is decided by the access-control
// policies: the endpoint is an ordinary TCP port on the peer, so management
// must allow it from the sending group, and the inbound firewall drops
// everything else. The server additionally refuses connections from outside
// the overlay and from addresses that are not a known peer.
//
// Transport security comes from WireGuard; the HTTP layer adds no encryption
// or authentication of its own.
package filesend

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"
	"unicode"
	"unicode/utf8"

	log "github.com/sirupsen/logrus"

	"github.com/netbirdio/netbird/client/iface/wgaddr"
)

const (
	// DefaultPort is the overlay TCP port the receiver listens on.
	DefaultPort = 22055

	// InboxDirEnv opts a peer into receiving files. Prototype only: a full
	// version carries this in the profile config and the daemon API.
	InboxDirEnv = "NB_FILE_INBOX_DIR"

	// DefaultMaxSize caps a single file.
	DefaultMaxSize int64 = 4 << 30

	putPrefix = "/v0/put/"

	inboxDirMode  = 0o700
	inboxFileMode = 0o600
	partialSuffix = ".partial"
	maxNameBytes  = 255
	maxDuplicates = 1000
)

// PeerResolver maps an overlay source address to the sending peer's name. ok
// is false for addresses that are not a known peer.
type PeerResolver func(ip netip.Addr) (name string, ok bool)

// Config configures a receiver.
type Config struct {
	// InboxDir receives the files. It is created with mode 0700.
	InboxDir string
	// Network restricts senders to the overlay. A zero value accepts any
	// source, which only tests should do.
	Network wgaddr.Address
	// Resolve, when set, refuses senders that are not a known peer and names
	// the sender in the log.
	Resolve PeerResolver
	// MaxSize caps a single file; zero means DefaultMaxSize.
	MaxSize int64
}

// Received describes a stored file; the server returns it as JSON.
type Received struct {
	Name string `json:"name"`
	Size int64  `json:"size"`
	From string `json:"from,omitempty"`
}

// Server receives files into an inbox directory.
type Server struct {
	cfg  Config
	http *http.Server
	// mu serialises picking a final name, so two uploads of the same name do
	// not race for it.
	mu sync.Mutex
}

// New returns a receiver for cfg.
func New(cfg Config) (*Server, error) {
	if cfg.InboxDir == "" || !filepath.IsAbs(cfg.InboxDir) {
		return nil, fmt.Errorf("inbox dir must be an absolute path, got %q", cfg.InboxDir)
	}
	if cfg.MaxSize <= 0 {
		cfg.MaxSize = DefaultMaxSize
	}
	if err := os.MkdirAll(cfg.InboxDir, inboxDirMode); err != nil {
		return nil, fmt.Errorf("create inbox dir: %w", err)
	}

	s := &Server{cfg: cfg}
	mux := http.NewServeMux()
	mux.HandleFunc(putPrefix, s.handlePut)
	s.http = &http.Server{
		Handler:           mux,
		ReadHeaderTimeout: 10 * time.Second,
		// No overall read timeout: a large file over a slow relay takes long.
		// IdleTimeout ends keep-alive connections nobody uses.
		IdleTimeout: 60 * time.Second,
	}
	return s, nil
}

// Serve accepts connections on ln until Close.
func (s *Server) Serve(ln net.Listener) error {
	err := s.http.Serve(ln)
	if errors.Is(err, http.ErrServerClosed) {
		return nil
	}
	return err
}

// Close stops the server and drops uploads in progress; their partial files
// are removed by the handlers.
func (s *Server) Close() error {
	return s.http.Close()
}

// sender checks the source of a request and returns the sender's name.
func (s *Server) sender(r *http.Request) (string, int, error) {
	ap, err := netip.ParseAddrPort(r.RemoteAddr)
	if err != nil {
		return "", http.StatusForbidden, fmt.Errorf("unparsable remote address %q", r.RemoteAddr)
	}
	ip := ap.Addr().Unmap()

	if n := s.cfg.Network; n.Network.IsValid() {
		if ip == n.IP || n.IPv6.IsValid() && ip == n.IPv6 {
			return "", http.StatusForbidden, fmt.Errorf("refuse file from own address %s", ip)
		}
		inV4 := n.Network.Contains(ip)
		inV6 := n.IPv6Net.IsValid() && n.IPv6Net.Contains(ip)
		if !inV4 && !inV6 {
			return "", http.StatusForbidden, fmt.Errorf("refuse file from non-NetBird address %s", ip)
		}
	}

	if s.cfg.Resolve == nil {
		return ip.String(), 0, nil
	}
	name, ok := s.cfg.Resolve(ip)
	if !ok {
		return "", http.StatusForbidden, fmt.Errorf("refuse file from unknown peer %s", ip)
	}
	return name, 0, nil
}

func (s *Server) handlePut(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPut {
		w.Header().Set("Allow", http.MethodPut)
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}

	from, code, err := s.sender(r)
	if err != nil {
		log.Warnf("file transfer: %v", err)
		http.Error(w, "forbidden", code)
		return
	}

	name, err := SanitizeName(strings.TrimPrefix(r.URL.Path, putPrefix))
	if err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}
	if r.ContentLength > s.cfg.MaxSize {
		http.Error(w, "file too large", http.StatusRequestEntityTooLarge)
		return
	}

	size, final, err := s.store(name, r.Body)
	switch {
	case errors.Is(err, errTooLarge):
		http.Error(w, "file too large", http.StatusRequestEntityTooLarge)
		return
	case err != nil:
		log.Warnf("file transfer from %s: store %q: %v", from, name, err)
		http.Error(w, "could not store file", http.StatusInternalServerError)
		return
	}

	log.Infof("file transfer: received %q (%d bytes) from %s", final, size, from)
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(http.StatusCreated)
	_ = json.NewEncoder(w).Encode(Received{Name: final, Size: size, From: from})
}

var errTooLarge = errors.New("file too large")

// store writes body to a partial file and renames it into place under a name
// that does not exist yet. The partial file never shows up under the final
// name, so a reader of the inbox only sees complete files.
func (s *Server) store(name string, body io.Reader) (int64, string, error) {
	partial, err := os.CreateTemp(s.cfg.InboxDir, "."+name+".*"+partialSuffix)
	if err != nil {
		return 0, "", fmt.Errorf("create partial file: %w", err)
	}
	partialPath := partial.Name()
	committed := false
	defer func() {
		if !committed {
			_ = partial.Close()
			_ = os.Remove(partialPath)
		}
	}()
	if err := partial.Chmod(inboxFileMode); err != nil {
		return 0, "", fmt.Errorf("chmod partial file: %w", err)
	}

	n, err := io.Copy(partial, io.LimitReader(body, s.cfg.MaxSize+1))
	if err != nil {
		return 0, "", fmt.Errorf("receive: %w", err)
	}
	if n > s.cfg.MaxSize {
		return 0, "", errTooLarge
	}
	if err := partial.Sync(); err != nil {
		return 0, "", fmt.Errorf("sync: %w", err)
	}
	if err := partial.Close(); err != nil {
		return 0, "", fmt.Errorf("close: %w", err)
	}

	s.mu.Lock()
	defer s.mu.Unlock()
	final, err := s.freeName(name)
	if err != nil {
		return 0, "", err
	}
	// Link, not rename: link fails if the target appeared in the meantime,
	// rename would replace it.
	if err := os.Link(partialPath, filepath.Join(s.cfg.InboxDir, final)); err != nil {
		return 0, "", fmt.Errorf("move into place: %w", err)
	}
	committed = true
	_ = os.Remove(partialPath)
	return n, final, nil
}

// freeName returns name, or "name (n).ext" for the first n not taken.
func (s *Server) freeName(name string) (string, error) {
	ext := filepath.Ext(name)
	base := strings.TrimSuffix(name, ext)
	candidate := name
	for i := 1; i <= maxDuplicates; i++ {
		if _, err := os.Lstat(filepath.Join(s.cfg.InboxDir, candidate)); errors.Is(err, os.ErrNotExist) {
			return candidate, nil
		}
		candidate = fmt.Sprintf("%s (%d)%s", base, i, ext)
	}
	return "", fmt.Errorf("too many files named %q", name)
}

// SanitizeName accepts a plain file name and refuses anything that could
// leave the inbox or hide in it: path separators, "." and "..", a leading dot,
// control characters, invalid UTF-8 and over-long names.
func SanitizeName(name string) (string, error) {
	switch {
	case name == "":
		return "", errors.New("empty file name")
	case len(name) > maxNameBytes:
		return "", errors.New("file name too long")
	case !utf8.ValidString(name):
		return "", errors.New("file name is not valid UTF-8")
	case strings.ContainsAny(name, `/\:`):
		return "", errors.New("file name must not contain a path")
	case strings.HasPrefix(name, "."):
		return "", errors.New("file name must not start with a dot")
	case strings.HasSuffix(name, partialSuffix):
		return "", errors.New("file name must not end in " + partialSuffix)
	case strings.TrimSpace(name) != name:
		return "", errors.New("file name must not start or end with white space")
	}
	for _, r := range name {
		if unicode.IsControl(r) || r == unicode.ReplacementChar {
			return "", errors.New("file name contains a control character")
		}
	}
	return name, nil
}
