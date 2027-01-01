package google

import (
	"context"
	"fmt"
	"io"
	"net/http"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/projectdiscovery/ratelimit"
	"github.com/projectdiscovery/uncover/sources"
	"github.com/stretchr/testify/require"
)

// numTransport returns as many items as the request asks for with "num"
type numTransport struct{}

func (numTransport) RoundTrip(req *http.Request) (*http.Response, error) {
	num, err := strconv.Atoi(req.URL.Query().Get("num"))
	if err != nil {
		return nil, err
	}
	items := make([]string, num)
	for i := range items {
		items[i] = fmt.Sprintf(`{"link":"https://example.com/%s/%d"}`, req.URL.Query().Get("start"), i)
	}
	return &http.Response{
		StatusCode: http.StatusOK,
		Header:     http.Header{"Content-Type": []string{"application/json"}},
		Body:       io.NopCloser(strings.NewReader(`{"items":[` + strings.Join(items, ",") + `]}`)),
		Request:    req,
	}, nil
}

func TestQueryHonorsLimitWithinPage(t *testing.T) {
	session, err := sources.NewSession(&sources.Keys{GoogleKey: "key", GoogleCX: "cx"}, 0, 5, 0, []string{"google"}, time.Second, "")
	require.NoError(t, err)
	session.RateLimits, err = ratelimit.NewMultiLimiter(context.Background(), &ratelimit.Options{IsUnlimited: true, Key: "google"})
	require.NoError(t, err)
	session.Client.HTTPClient.Transport = numTransport{}

	ch, err := (&Agent{}).Query(context.Background(), session, &sources.Query{Query: "site:example.com", Limit: 15})
	require.NoError(t, err)

	count := 0
	for result := range ch {
		require.NoError(t, result.Error)
		count++
	}
	require.Equal(t, 15, count)
}

func TestQueryZeroLimitReturnsEverything(t *testing.T) {
	session, err := sources.NewSession(&sources.Keys{GoogleKey: "key", GoogleCX: "cx"}, 0, 5, 0, []string{"google"}, time.Second, "")
	require.NoError(t, err)
	session.RateLimits, err = ratelimit.NewMultiLimiter(context.Background(), &ratelimit.Options{IsUnlimited: true, Key: "google"})
	require.NoError(t, err)
	session.Client.HTTPClient.Transport = numTransport{}

	ch, err := (&Agent{}).Query(context.Background(), session, &sources.Query{Query: "site:example.com"})
	require.NoError(t, err)

	count := 0
	for result := range ch {
		require.NoError(t, result.Error)
		count++
	}
	// the API never returns more than 100 results
	require.Equal(t, 100, count)
}
