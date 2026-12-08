package onyphe

import (
	"context"
	"io"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/projectdiscovery/ratelimit"
	"github.com/projectdiscovery/uncover/sources"
	"github.com/stretchr/testify/require"
)

// pageTransport always returns a full page of 10 results out of 100
type pageTransport struct{}

func (pageTransport) RoundTrip(req *http.Request) (*http.Response, error) {
	rows := strings.TrimSuffix(strings.Repeat(`{"ip":"192.0.2.1","port":80},`, 10), ",")
	return &http.Response{
		StatusCode: http.StatusOK,
		Header:     http.Header{"Content-Type": []string{"application/json"}},
		Body:       io.NopCloser(strings.NewReader(`{"error":0,"total":100,"results":[` + rows + `]}`)),
		Request:    req,
	}, nil
}

func TestQueryHonorsLimitWithinPage(t *testing.T) {
	session, err := sources.NewSession(&sources.Keys{OnypheKey: "key"}, 0, 5, 0, []string{"onyphe"}, time.Second, "")
	require.NoError(t, err)
	session.RateLimits, err = ratelimit.NewMultiLimiter(context.Background(), &ratelimit.Options{IsUnlimited: true, Key: "onyphe"})
	require.NoError(t, err)
	session.Client.HTTPClient.Transport = pageTransport{}

	ch, err := (&Agent{}).Query(context.Background(), session, &sources.Query{Query: "port:80", Limit: 15})
	require.NoError(t, err)

	count := 0
	for result := range ch {
		require.NoError(t, result.Error)
		count++
	}
	require.Equal(t, 15, count)
}
