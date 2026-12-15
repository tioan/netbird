//go:build !js

package server

import (
	"bufio"
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"

	"github.com/gliderlabs/ssh"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	cryptossh "golang.org/x/crypto/ssh"

	nbssh "github.com/netbirdio/netbird/client/ssh"
)

func startRecordingServer(t *testing.T, dir string) (string, []byte) {
	t.Helper()

	hostKey, err := nbssh.GeneratePrivateKey(nbssh.ED25519)
	require.NoError(t, err)
	srv := New(&Config{HostKeyPEM: hostKey})
	srv.SetAllowRootLogin(true)
	srv.SetSessionRecordingDir(dir)
	addr := StartTestServer(t, srv)
	t.Cleanup(func() { require.NoError(t, srv.Stop()) })
	return addr, hostKey
}

type castFile struct {
	header recordingHeader
	events [][]any
}

// readCast waits for the single recording in dir to be closed by the server,
// which happens after the client sees the session end, and parses it.
func readCast(t *testing.T, dir string) castFile {
	t.Helper()

	var files []string
	require.Eventually(t, func() bool {
		var err error
		files, err = filepath.Glob(filepath.Join(dir, "*.cast"))
		return err == nil && len(files) == 1
	}, 5*time.Second, 20*time.Millisecond, "expected one recording")

	info, err := os.Stat(files[0])
	require.NoError(t, err)
	if runtime.GOOS != "windows" {
		assert.Equal(t, os.FileMode(recordingFileMode), info.Mode().Perm())
	}

	var cast castFile
	// The server closes the file after the client has seen the exit status, so
	// wait until the last event has been written.
	require.Eventually(t, func() bool {
		data, err := os.ReadFile(files[0])
		if err != nil {
			return false
		}
		cast = castFile{}
		sc := bufio.NewScanner(bytes.NewReader(data))
		if !sc.Scan() || json.Unmarshal(sc.Bytes(), &cast.header) != nil {
			return false
		}
		for sc.Scan() {
			var ev []any
			if json.Unmarshal(sc.Bytes(), &ev) != nil {
				return false
			}
			cast.events = append(cast.events, ev)
		}
		return len(cast.events) > 0
	}, 5*time.Second, 20*time.Millisecond)
	return cast
}

func castOutput(cast castFile) string {
	var b strings.Builder
	for _, ev := range cast.events {
		if ev[1] == "o" {
			b.WriteString(ev[2].(string))
		}
	}
	return b.String()
}

func TestRecording_ExecSessionIsRecorded(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("uses a POSIX shell command")
	}
	dir := filepath.Join(t.TempDir(), "rec")
	addr, hostKey := startRecordingServer(t, dir)
	client := dialNoAuthServer(t, addr, hostKey)

	session, err := client.NewSession()
	require.NoError(t, err)
	out, err := session.CombinedOutput("echo hello-recording; echo grüße >&2")
	require.NoError(t, err)
	assert.Contains(t, string(out), "hello-recording")

	cast := readCast(t, dir)
	assert.Equal(t, 2, cast.header.Version)
	assert.Equal(t, "echo hello-recording; echo grüße >&2", cast.header.Command)
	assert.False(t, cast.header.NetBird.PTY)
	assert.NotEmpty(t, cast.header.NetBird.RemoteAddr)
	assert.NotEmpty(t, cast.header.NetBird.User)

	recorded := castOutput(cast)
	assert.Contains(t, recorded, "hello-recording", "stdout is recorded")
	assert.Contains(t, recorded, "grüße", "stderr is recorded, UTF-8 intact")

	info, err := os.Stat(dir)
	require.NoError(t, err)
	assert.Equal(t, os.FileMode(recordingDirMode), info.Mode().Perm())
}

func TestRecording_PtySessionRecordsSizeAndResize(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("stty is not available")
	}
	dir := filepath.Join(t.TempDir(), "rec")
	addr, hostKey := startRecordingServer(t, dir)
	client := dialNoAuthServer(t, addr, hostKey)

	session, err := client.NewSession()
	require.NoError(t, err)
	t.Cleanup(func() { _ = session.Close() })

	var out bytes.Buffer
	session.Stdout = &out
	require.NoError(t, session.RequestPty("xterm-256color", 30, 100, cryptossh.TerminalModes{}))
	require.NoError(t, session.Start("sleep 1; stty size"))
	time.Sleep(300 * time.Millisecond)
	require.NoError(t, session.WindowChange(50, 132))
	require.NoError(t, session.Wait())
	assert.Contains(t, out.String(), "50 132", "the resize still reaches the pty")

	cast := readCast(t, dir)
	assert.True(t, cast.header.NetBird.PTY)
	assert.Equal(t, 100, cast.header.Width)
	assert.Equal(t, 30, cast.header.Height)
	assert.Equal(t, "xterm-256color", cast.header.Env["TERM"])

	var resizes []string
	for _, ev := range cast.events {
		if ev[1] == "r" {
			resizes = append(resizes, ev[2].(string))
		}
	}
	assert.Equal(t, []string{"132x50"}, resizes, "only the real resize is recorded, not the initial size")
	assert.Contains(t, castOutput(cast), "50 132")
}

// A session that is meant to be recorded must not run when the recording
// cannot be created.
func TestRecording_FailsClosed(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("uses a POSIX shell command")
	}
	parent := t.TempDir()
	blocker := filepath.Join(parent, "file")
	require.NoError(t, os.WriteFile(blocker, nil, 0o600))
	// A directory below a regular file can never be created.
	addr, hostKey := startRecordingServer(t, filepath.Join(blocker, "rec"))
	client := dialNoAuthServer(t, addr, hostKey)

	marker := filepath.Join(parent, "ran")
	session, err := client.NewSession()
	require.NoError(t, err)
	out, err := session.CombinedOutput("touch " + marker)
	require.Error(t, err)
	assert.Contains(t, string(out), "session recording failed")
	_, statErr := os.Stat(marker)
	assert.True(t, os.IsNotExist(statErr), "command must not have run")
}

func TestCompleteUTF8Prefix(t *testing.T) {
	euro := []byte("€") // 3 bytes
	cases := []struct {
		name string
		in   []byte
		want int
	}{
		{"empty", nil, 0},
		{"ascii", []byte("abc"), 3},
		{"complete multibyte", append([]byte("a"), euro...), 4},
		{"one byte of three", append([]byte("a"), euro[0]), 1},
		{"two bytes of three", append([]byte("a"), euro[:2]...), 1},
		{"invalid byte", []byte{'a', 0xff}, 2},
		{"lone continuation", []byte{'a', 0x80}, 2},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			assert.Equal(t, tc.want, completeUTF8Prefix(tc.in))
		})
	}
}

type bufCloser struct{ bytes.Buffer }

func (b *bufCloser) Close() error { return nil }

func TestRecorder_SplitMultibyteIsJoined(t *testing.T) {
	var buf bufCloser
	rec := &sessionRecorder{w: &buf, start: time.Now()}
	euro := []byte("€")
	rec.output(append([]byte("x"), euro[0]))
	rec.output(euro[1:])
	require.NoError(t, rec.Close())

	var got strings.Builder
	sc := bufio.NewScanner(&buf.Buffer)
	for sc.Scan() {
		var ev []any
		require.NoError(t, json.Unmarshal(sc.Bytes(), &ev))
		got.WriteString(ev[2].(string))
	}
	assert.Equal(t, "x€", got.String())
	assert.NotContains(t, got.String(), "�")
}

func TestRecorder_ResizeSkipsUnchangedAndEmpty(t *testing.T) {
	var buf bufCloser
	rec := &sessionRecorder{w: &buf, start: time.Now(), width: 80, height: 24}
	rec.resize(ssh.Window{Width: 80, Height: 24})
	rec.resize(ssh.Window{Width: 0, Height: 0})
	rec.resize(ssh.Window{Width: 100, Height: 40})
	rec.resize(ssh.Window{Width: 100, Height: 40})
	require.NoError(t, rec.Close())
	assert.Equal(t, 1, strings.Count(buf.String(), `"r"`))
	assert.Contains(t, buf.String(), `"100x40"`)
}

func TestRecordingFileName(t *testing.T) {
	ts := time.Date(2026, 12, 15, 13, 4, 5, 0, time.UTC)
	name := recordingFileName(ts, sessionKey("alice@100.64.0.2:51234-0a1b2c3d"))
	assert.Equal(t, "20261215T130405Z-alice_100.64.0.2_51234-0a1b2c3d.cast", name)
	assert.NotContains(t, recordingFileName(ts, sessionKey("../../etc/x")), "/")
}
