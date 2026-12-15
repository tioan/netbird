package netmapcache

import (
	"os"
	"strconv"
	"time"

	log "github.com/sirupsen/logrus"
)

const (
	// EnvEnable turns the cache on ("true"). Off by default.
	EnvEnable = "NB_NETWORK_MAP_CACHE"
	// EnvMaxAge sets how long a cached map may be used, as a Go duration.
	EnvMaxAge = "NB_NETWORK_MAP_CACHE_MAX_AGE"

	// DefaultMaxAge is the default lifetime of a cached map. Revocations made
	// while a peer runs from the cache take effect on it at the latest then.
	DefaultMaxAge = 24 * time.Hour
	// MaxMaxAge caps the configurable lifetime.
	MaxMaxAge = 7 * 24 * time.Hour
)

// Options says whether the cache is used and for how long an entry is valid.
type Options struct {
	Enabled bool
	MaxAge  time.Duration
}

// OptionsFromEnv reads the options from the environment. A local switch is
// the prototype's only control; a Management account setting would decide it
// centrally (see the design note).
func OptionsFromEnv() Options {
	return parseOptions(os.Getenv(EnvEnable), os.Getenv(EnvMaxAge))
}

func parseOptions(enable, maxAge string) Options {
	opts := Options{MaxAge: DefaultMaxAge}
	if enable != "" {
		on, err := strconv.ParseBool(enable)
		if err != nil {
			log.Warnf("ignoring %s=%q: %v", EnvEnable, enable, err)
		}
		opts.Enabled = on
	}
	if maxAge != "" {
		d, err := time.ParseDuration(maxAge)
		switch {
		case err != nil:
			log.Warnf("ignoring %s=%q: %v", EnvMaxAge, maxAge, err)
		case d <= 0:
			log.Warnf("ignoring %s=%q: must be positive", EnvMaxAge, maxAge)
		case d > MaxMaxAge:
			log.Warnf("%s=%q is above the maximum, using %s", EnvMaxAge, maxAge, MaxMaxAge)
			opts.MaxAge = MaxMaxAge
		default:
			opts.MaxAge = d
		}
	}
	return opts
}
