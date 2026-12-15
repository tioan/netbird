package proxy

import (
	"strings"
	"testing"
)

func TestValidateACMEChallengeType(t *testing.T) {
	for _, tc := range []struct {
		in, want string
	}{
		{"", "tls-alpn-01"},
		{"tls-alpn-01", "tls-alpn-01"},
		{"http-01", "http-01"},
	} {
		got, err := validateACMEChallengeType(tc.in)
		if err != nil || got != tc.want {
			t.Errorf("validateACMEChallengeType(%q) = %q, %v; want %q, nil", tc.in, got, err, tc.want)
		}
	}

	for _, in := range []string{"dns-01", "TLS-ALPN-01", "http01", " http-01"} {
		_, err := validateACMEChallengeType(in)
		if err == nil {
			t.Errorf("validateACMEChallengeType(%q) returned no error", in)
			continue
		}
		for _, name := range []string{"tls-alpn-01", "http-01"} {
			if !strings.Contains(err.Error(), name) {
				t.Errorf("error for %q does not name %s: %v", in, name, err)
			}
		}
	}
}
