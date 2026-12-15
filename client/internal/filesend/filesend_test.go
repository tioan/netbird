package filesend

import (
	"bytes"
	"context"
	"crypto/rand"
	"net"
	"net/http"
	"net/netip"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/netbirdio/netbird/client/iface/wgaddr"
)

func startServer(t *testing.T, cfg Config) (string, int) {
	t.Helper()
	srv, err := New(cfg)
	require.NoError(t, err)
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	require.NoError(t, err)
	go func() { _ = srv.Serve(ln) }()
	t.Cleanup(func() { _ = srv.Close() })
	addr := ln.Addr().(*net.TCPAddr)
	return "127.0.0.1", addr.Port
}

func writeFile(t *testing.T, dir, name string, data []byte) string {
	t.Helper()
	p := filepath.Join(dir, name)
	require.NoError(t, os.WriteFile(p, data, 0o600))
	return p
}

func inboxNames(t *testing.T, dir string) []string {
	t.Helper()
	entries, err := os.ReadDir(dir)
	require.NoError(t, err)
	var names []string
	for _, e := range entries {
		names = append(names, e.Name())
	}
	return names
}

func TestSendAndReceive(t *testing.T) {
	inbox := filepath.Join(t.TempDir(), "inbox")
	host, port := startServer(t, Config{InboxDir: inbox})

	data := make([]byte, 3<<20)
	_, err := rand.Read(data)
	require.NoError(t, err)
	src := writeFile(t, t.TempDir(), "photo 1.jpg", data)

	got, err := Send(context.Background(), nil, host, port, src)
	require.NoError(t, err)
	assert.Equal(t, "photo 1.jpg", got.Name)
	assert.Equal(t, int64(len(data)), got.Size)
	assert.Equal(t, "127.0.0.1", got.From)

	stored, err := os.ReadFile(filepath.Join(inbox, "photo 1.jpg"))
	require.NoError(t, err)
	assert.True(t, bytes.Equal(data, stored))

	info, err := os.Stat(filepath.Join(inbox, "photo 1.jpg"))
	require.NoError(t, err)
	assert.Equal(t, os.FileMode(inboxFileMode), info.Mode().Perm())
	dirInfo, err := os.Stat(inbox)
	require.NoError(t, err)
	assert.Equal(t, os.FileMode(inboxDirMode), dirInfo.Mode().Perm())

	// A second file of the same name does not replace the first.
	got, err = Send(context.Background(), nil, host, port, writeFile(t, t.TempDir(), "photo 1.jpg", []byte("second")))
	require.NoError(t, err)
	assert.Equal(t, "photo 1 (1).jpg", got.Name)
	assert.ElementsMatch(t, []string{"photo 1.jpg", "photo 1 (1).jpg"}, inboxNames(t, inbox), "no partial files left")
}

func TestTooLargeIsRefusedAndLeavesNothing(t *testing.T) {
	inbox := filepath.Join(t.TempDir(), "inbox")
	host, port := startServer(t, Config{InboxDir: inbox, MaxSize: 1024})

	_, err := Send(context.Background(), nil, host, port, writeFile(t, t.TempDir(), "big.bin", make([]byte, 2048)))
	require.Error(t, err)
	assert.Contains(t, err.Error(), "413")
	assert.Empty(t, inboxNames(t, inbox))

	// Without a Content-Length the limit is enforced while reading.
	req, err := http.NewRequest(http.MethodPut, "http://"+net.JoinHostPort(host, strconv.Itoa(port))+putPrefix+"chunked.bin",
		struct{ *bytes.Reader }{bytes.NewReader(make([]byte, 4096))})
	require.NoError(t, err)
	resp, err := http.DefaultClient.Do(req)
	require.NoError(t, err)
	_ = resp.Body.Close()
	assert.Equal(t, http.StatusRequestEntityTooLarge, resp.StatusCode)
	assert.Empty(t, inboxNames(t, inbox))
}

func TestRawPathsAreRefused(t *testing.T) {
	inbox := filepath.Join(t.TempDir(), "inbox")
	host, port := startServer(t, Config{InboxDir: inbox})
	base := "http://" + net.JoinHostPort(host, strconv.Itoa(port)) + putPrefix

	for _, p := range []string{"..%2Fescape", "%2E%2E", ".hidden", "a%2Fb", "x%00y", "a%5Cb", "x.partial"} {
		req, err := http.NewRequest(http.MethodPut, base+p, strings.NewReader("x"))
		require.NoError(t, err)
		resp, err := http.DefaultClient.Do(req)
		require.NoError(t, err)
		_ = resp.Body.Close()
		assert.Equal(t, http.StatusBadRequest, resp.StatusCode, p)
	}
	resp, err := http.Get(base + "x")
	require.NoError(t, err)
	_ = resp.Body.Close()
	assert.Equal(t, http.StatusMethodNotAllowed, resp.StatusCode)
	assert.Empty(t, inboxNames(t, inbox))
	_, err = os.Stat(filepath.Join(filepath.Dir(inbox), "escape"))
	assert.True(t, os.IsNotExist(err))
}

func TestSourceChecks(t *testing.T) {
	overlay := wgaddr.Address{
		IP:      netip.MustParseAddr("100.64.0.1"),
		Network: netip.MustParsePrefix("100.64.0.0/16"),
	}

	t.Run("outside overlay", func(t *testing.T) {
		inbox := filepath.Join(t.TempDir(), "inbox")
		host, port := startServer(t, Config{InboxDir: inbox, Network: overlay})
		_, err := Send(context.Background(), nil, host, port, writeFile(t, t.TempDir(), "a.txt", []byte("a")))
		require.Error(t, err)
		assert.Contains(t, err.Error(), "403")
		assert.Empty(t, inboxNames(t, inbox))
	})

	t.Run("unknown peer", func(t *testing.T) {
		inbox := filepath.Join(t.TempDir(), "inbox")
		host, port := startServer(t, Config{InboxDir: inbox, Resolve: func(netip.Addr) (string, bool) { return "", false }})
		_, err := Send(context.Background(), nil, host, port, writeFile(t, t.TempDir(), "a.txt", []byte("a")))
		require.Error(t, err)
		assert.Contains(t, err.Error(), "403")
		assert.Empty(t, inboxNames(t, inbox))
	})

	t.Run("known peer is named", func(t *testing.T) {
		inbox := filepath.Join(t.TempDir(), "inbox")
		host, port := startServer(t, Config{InboxDir: inbox, Resolve: func(ip netip.Addr) (string, bool) {
			return "laptop.netbird.cloud", ip.IsLoopback()
		}})
		got, err := Send(context.Background(), nil, host, port, writeFile(t, t.TempDir(), "a.txt", []byte("a")))
		require.NoError(t, err)
		assert.Equal(t, "laptop.netbird.cloud", got.From)
	})
}

func TestSanitizeName(t *testing.T) {
	ok := []string{"a.txt", "Grüße.pdf", "IMG_0001.HEIC", "with space.md", "x..y"}
	for _, n := range ok {
		got, err := SanitizeName(n)
		assert.NoError(t, err, n)
		assert.Equal(t, n, got)
	}
	bad := []string{"", ".", "..", "../a", "a/b", `a\b`, "C:x", ".bashrc", " lead", "trail ", "a\x00b", "a\nb",
		"\xff", strings.Repeat("a", 256), "x.partial"}
	for _, n := range bad {
		_, err := SanitizeName(n)
		assert.Error(t, err, "%q", n)
	}
}

func TestNewRequiresAbsoluteInbox(t *testing.T) {
	_, err := New(Config{InboxDir: "relative"})
	assert.Error(t, err)
	_, err = New(Config{})
	assert.Error(t, err)
}
