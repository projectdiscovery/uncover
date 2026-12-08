package runner

import (
	"testing"
	"time"

	"github.com/stretchr/testify/require"
)

func TestNewRunnerAppliesNetworkOptions(t *testing.T) {
	tests := []struct {
		name    string
		options Options
		limit   uint
		unit    time.Duration
	}{
		{name: "defaults", options: Options{}, limit: 30, unit: time.Minute},
		{name: "per second", options: Options{RateLimit: 5}, limit: 5, unit: time.Second},
		{name: "per minute", options: Options{RateLimitMinute: 7}, limit: 7, unit: time.Minute},
		{name: "per minute wins", options: Options{RateLimit: 5, RateLimitMinute: 7}, limit: 7, unit: time.Minute},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			options := tt.options
			// daydaymap has no entry in sources.DefaultRateLimits
			options.Engine = []string{"daydaymap"}
			options.Timeout = 12
			options.Retries = 3
			// keeps os.Stdout out of the output writer, which Close would close
			options.Verbose = true

			r, err := NewRunner(&options)
			require.NoError(t, err)
			defer r.Close()

			require.Equal(t, 12*time.Second, r.service.Session.Client.HTTPClient.Timeout)
			require.Equal(t, 3, r.service.Session.RetryMax)
			require.Equal(t, tt.unit, r.service.Options.RateLimitUnit)
			limit, err := r.service.Session.RateLimits.GetLimit("daydaymap")
			require.NoError(t, err)
			require.Equal(t, tt.limit, limit)
		})
	}
}
