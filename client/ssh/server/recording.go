package server

import (
	"encoding/json"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"
	"unicode/utf8"

	"github.com/gliderlabs/ssh"
)

// Session recording writes the terminal output of shell and exec sessions to
// asciicast v2 files (https://docs.asciinema.org/manual/asciicast/v2/), one file
// per session, so they can be replayed with `asciinema play`. Only output and
// resize events are recorded: input would capture passwords typed at prompts
// that do not echo. SFTP and port forwarding are not recorded.

const (
	recordingDirMode  = 0o700
	recordingFileMode = 0o600

	defaultRecordingWidth  = 80
	defaultRecordingHeight = 24
)

// SetSessionRecordingDir enables session recording into dir. An empty dir
// disables it. When recording is enabled and the file for a session cannot be
// created, the session is refused rather than run unrecorded.
func (s *Server) SetSessionRecordingDir(dir string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.recordingDir = dir
}

func (s *Server) sessionRecordingDir() string {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return s.recordingDir
}

// recordingMeta is NetBird-specific header data. asciicast v2 players ignore
// header keys they do not know.
type recordingMeta struct {
	Session     string `json:"session"`
	User        string `json:"user"`
	JWTUser     string `json:"jwt_user,omitempty"`
	RemoteAddr  string `json:"remote_addr"`
	LocalAddr   string `json:"local_addr"`
	PTY         bool   `json:"pty"`
	ClientIdent string `json:"client_version,omitempty"`
}

type recordingHeader struct {
	Version   int               `json:"version"`
	Width     int               `json:"width"`
	Height    int               `json:"height"`
	Timestamp int64             `json:"timestamp"`
	Command   string            `json:"command,omitempty"`
	Env       map[string]string `json:"env,omitempty"`
	NetBird   recordingMeta     `json:"netbird"`
}

// sessionRecorder appends asciicast v2 events to a file. It is safe for
// concurrent use: stdout and stderr of a session are written from different
// goroutines.
type sessionRecorder struct {
	mu      sync.Mutex
	w       io.WriteCloser
	start   time.Time
	pending []byte // incomplete UTF-8 sequence carried to the next write
	width   int    // last recorded terminal size, to skip repeated resizes
	height  int
	err     error
	closed  bool
}

func recordingFileName(start time.Time, key sessionKey) string {
	safe := strings.Map(func(r rune) rune {
		switch {
		case r >= 'a' && r <= 'z', r >= 'A' && r <= 'Z', r >= '0' && r <= '9', r == '-', r == '.':
			return r
		default:
			return '_'
		}
	}, string(key))
	return fmt.Sprintf("%s-%s.cast", start.UTC().Format("20060102T150405Z"), safe)
}

// newSessionRecorder creates the recording file for a session in dir and writes
// its header.
func newSessionRecorder(dir string, key sessionKey, sess ssh.Session, jwtUser string) (*sessionRecorder, string, error) {
	if err := os.MkdirAll(dir, recordingDirMode); err != nil {
		return nil, "", fmt.Errorf("create recording dir: %w", err)
	}

	start := time.Now()
	path := filepath.Join(dir, recordingFileName(start, key))
	// O_EXCL: never append to or replace a recording that already exists.
	f, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, recordingFileMode)
	if err != nil {
		return nil, "", fmt.Errorf("create recording file: %w", err)
	}

	ptyReq, _, isPty := sess.Pty()
	header := recordingHeader{
		Version:   2,
		Width:     defaultRecordingWidth,
		Height:    defaultRecordingHeight,
		Timestamp: start.Unix(),
		Command:   sess.RawCommand(),
		NetBird: recordingMeta{
			Session:    string(key),
			User:       sessionUser(sess),
			JWTUser:    jwtUser,
			RemoteAddr: sess.RemoteAddr().String(),
			LocalAddr:  sess.LocalAddr().String(),
			PTY:        isPty,
		},
	}
	if v, ok := sess.Context().Value(ssh.ContextKeyClientVersion).(string); ok {
		header.NetBird.ClientIdent = v
	}
	if isPty {
		if ptyReq.Window.Width > 0 && ptyReq.Window.Height > 0 {
			header.Width, header.Height = ptyReq.Window.Width, ptyReq.Window.Height
		}
		if ptyReq.Term != "" {
			header.Env = map[string]string{"TERM": ptyReq.Term}
		}
	}

	line, err := json.Marshal(header)
	if err != nil {
		_ = f.Close()
		return nil, "", fmt.Errorf("encode recording header: %w", err)
	}
	if _, err := f.Write(append(line, '\n')); err != nil {
		_ = f.Close()
		return nil, "", fmt.Errorf("write recording header: %w", err)
	}

	return &sessionRecorder{w: f, start: start, width: header.Width, height: header.Height}, path, nil
}

// writeEvent appends one event line. Errors are kept and stop further writes;
// a recording that failed is not allowed to break the session it records.
func (r *sessionRecorder) writeEvent(kind, data string) {
	if r.err != nil || r.closed {
		return
	}
	elapsed := time.Since(r.start).Seconds()
	line, err := json.Marshal([]any{elapsed, kind, data})
	if err != nil {
		r.err = err
		return
	}
	if _, err := r.w.Write(append(line, '\n')); err != nil {
		r.err = err
	}
}

// output records terminal output. A multi-byte UTF-8 character split across two
// writes is held back until it is complete, so JSON encoding does not replace
// its halves with U+FFFD.
func (r *sessionRecorder) output(p []byte) {
	r.mu.Lock()
	defer r.mu.Unlock()

	data := p
	if len(r.pending) > 0 {
		data = make([]byte, 0, len(r.pending)+len(p))
		data = append(append(data, r.pending...), p...)
	}
	cut := completeUTF8Prefix(data)
	// Copy: data may be the caller's buffer, which it reuses.
	r.pending = append([]byte(nil), data[cut:]...)
	if cut > 0 {
		r.writeEvent("o", string(data[:cut]))
	}
}

// resize records a terminal size change. The SSH library delivers the size from
// the pty request as the first window change, and clients without a terminal
// send 0x0: neither is a change worth an event.
func (r *sessionRecorder) resize(win ssh.Window) {
	r.mu.Lock()
	defer r.mu.Unlock()
	if win.Width <= 0 || win.Height <= 0 || (win.Width == r.width && win.Height == r.height) {
		return
	}
	r.width, r.height = win.Width, win.Height
	r.writeEvent("r", fmt.Sprintf("%dx%d", win.Width, win.Height))
}

func (r *sessionRecorder) Close() error {
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.closed {
		return nil
	}
	if len(r.pending) > 0 {
		r.writeEvent("o", string(r.pending))
		r.pending = nil
	}
	r.closed = true
	if err := r.w.Close(); err != nil && r.err == nil {
		r.err = err
	}
	return r.err
}

// completeUTF8Prefix returns the length of the longest prefix of p that does
// not end inside a multi-byte UTF-8 sequence. Invalid bytes count as complete.
func completeUTF8Prefix(p []byte) int {
	// A UTF-8 sequence is at most 4 bytes, so only the last 3 can be an
	// incomplete start.
	for i := len(p) - 1; i >= 0 && i >= len(p)-3; i-- {
		if !utf8.RuneStart(p[i]) {
			continue
		}
		if utf8.FullRune(p[i:]) {
			return len(p)
		}
		return i
	}
	return len(p)
}

// recordedSession is an ssh.Session whose output and window changes are copied
// to a recorder.
type recordedSession struct {
	ssh.Session
	rec *sessionRecorder

	winOnce sync.Once
	winCh   <-chan ssh.Window
}

func newRecordedSession(sess ssh.Session, rec *sessionRecorder) *recordedSession {
	return &recordedSession{Session: sess, rec: rec}
}

func (r *recordedSession) Write(p []byte) (int, error) {
	n, err := r.Session.Write(p)
	if n > 0 {
		r.rec.output(p[:n])
	}
	return n, err
}

func (r *recordedSession) Stderr() io.ReadWriter {
	return &recordedStderr{ReadWriter: r.Session.Stderr(), rec: r.rec}
}

// Pty returns the session's window changes through a channel that also records
// them. The channel closes when the session's channel closes.
func (r *recordedSession) Pty() (ssh.Pty, <-chan ssh.Window, bool) {
	ptyReq, src, isPty := r.Session.Pty()
	if !isPty || src == nil {
		return ptyReq, src, isPty
	}
	r.winOnce.Do(func() {
		out := make(chan ssh.Window)
		r.winCh = out
		go func() {
			defer close(out)
			for win := range src {
				r.rec.resize(win)
				out <- win
			}
		}()
	})
	return ptyReq, r.winCh, isPty
}

type recordedStderr struct {
	io.ReadWriter
	rec *sessionRecorder
}

func (r *recordedStderr) Write(p []byte) (int, error) {
	n, err := r.ReadWriter.Write(p)
	if n > 0 {
		r.rec.output(p[:n])
	}
	return n, err
}
