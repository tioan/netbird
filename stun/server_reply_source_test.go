package stun

import (
	"net"
	"runtime"
	"testing"
	"time"

	"github.com/pion/stun/v3"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// queryFrom sends one binding request on a connected socket to target and
// returns the response. A connected socket drops datagrams from any other
// address, as STUN clients do, so a reply from the wrong source times out.
func queryFrom(t *testing.T, target *net.UDPAddr) (*stun.Message, error) {
	t.Helper()
	clientConn, err := net.DialUDP("udp", nil, target)
	require.NoError(t, err)
	defer clientConn.Close()

	msg, err := stun.Build(stun.TransactionID, stun.BindingRequest)
	require.NoError(t, err)

	buf := make([]byte, 1500)
	var lastErr error
	for i := 0; i < 20; i++ {
		_, err = clientConn.Write(msg.Raw)
		require.NoError(t, err)

		_ = clientConn.SetReadDeadline(time.Now().Add(100 * time.Millisecond))
		n, err := clientConn.Read(buf)
		if err != nil {
			lastErr = err
			continue
		}
		response := &stun.Message{Raw: append([]byte(nil), buf[:n]...)}
		if err := response.Decode(); err != nil {
			return nil, err
		}
		return response, nil
	}
	return nil, lastErr
}

func startWildcardServer(t *testing.T, network string) int {
	t.Helper()
	conn, err := net.ListenUDP(network, &net.UDPAddr{Port: 0})
	require.NoError(t, err)
	server := NewServer([]*net.UDPConn{conn}, "debug")
	go func() {
		_ = server.Listen()
	}()
	t.Cleanup(func() {
		_ = conn.Close()
		_ = server.Shutdown()
	})
	return conn.LocalAddr().(*net.UDPAddr).Port
}

// TestServer_WildcardListener checks that a listener on the unspecified
// address answers on every platform.
func TestServer_WildcardListener(t *testing.T) {
	for _, network := range []string{"udp", "udp4"} {
		t.Run(network, func(t *testing.T) {
			port := startWildcardServer(t, network)

			response, err := queryFrom(t, &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: port})
			require.NoError(t, err)
			assert.Equal(t, stun.BindingSuccess, response.Type)
		})
	}
}

// TestServer_RepliesFromQueriedAddress queries a wildcard listener at
// 127.0.0.2. The kernel would source a reply to 127.0.0.1 from 127.0.0.1,
// which the client's connected socket drops; the server must reply from
// 127.0.0.2. Linux routes all of 127.0.0.0/8 to lo, other systems do not.
func TestServer_RepliesFromQueriedAddress(t *testing.T) {
	if runtime.GOOS != "linux" {
		t.Skip("needs 127.0.0.2 on the loopback interface (Linux)")
	}
	for _, network := range []string{"udp", "udp4"} {
		t.Run(network, func(t *testing.T) {
			port := startWildcardServer(t, network)

			response, err := queryFrom(t, &net.UDPAddr{IP: net.IPv4(127, 0, 0, 2), Port: port})
			require.NoError(t, err, "no reply from 127.0.0.2")
			assert.Equal(t, stun.BindingSuccess, response.Type)

			var xorAddr stun.XORMappedAddress
			require.NoError(t, xorAddr.GetFrom(response))
			assert.True(t, xorAddr.IP.Equal(net.IPv4(127, 0, 0, 1)), "mapped address %s", xorAddr.IP)
		})
	}
}
