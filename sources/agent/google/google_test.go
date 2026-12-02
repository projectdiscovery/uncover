package google

import (
	"context"
	"fmt"
	"io"
	"net/http"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/projectdiscovery/ratelimit"
	"github.com/projectdiscovery/uncover/sources"
	"github.com/stretchr/testify/require"
)

type recordingTransport struct {
	mu     sync.Mutex
	starts []string
}

func (r *recordingTransport) RoundTrip(req *http.Request) (*http.Response, error) {
	start := req.URL.Query().Get("start")
	r.mu.Lock()
	r.starts = append(r.starts, start)
	r.mu.Unlock()

	items := make([]string, 10)
	for i := range items {
		items[i] = fmt.Sprintf(`{"link":"https://example.com/%s/%d"}`, start, i)
	}
	return &http.Response{
		StatusCode: http.StatusOK,
		Header:     http.Header{"Content-Type": []string{"application/json"}},
		Body:       io.NopCloser(strings.NewReader(`{"items":[` + strings.Join(items, ",") + `]}`)),
		Request:    req,
	}, nil
}

func TestQueryAdvancesStartByResultIndex(t *testing.T) {
	session, err := sources.NewSession(&sources.Keys{GoogleKey: "key", GoogleCX: "cx"}, 0, 5, 0, []string{"google"}, time.Second, "")
	require.NoError(t, err)
	session.RateLimits, err = ratelimit.NewMultiLimiter(context.Background(), &ratelimit.Options{IsUnlimited: true, Key: "google"})
	require.NoError(t, err)
	transport := &recordingTransport{}
	session.Client.HTTPClient.Transport = transport

	ch, err := (&Agent{}).Query(context.Background(), session, &sources.Query{Query: "site:example.com", Limit: 25})
	require.NoError(t, err)

	count := 0
	for result := range ch {
		require.NoError(t, result.Error)
		count++
	}
	require.Equal(t, []string{"1", "11", "21"}, transport.starts)
	require.Equal(t, 30, count)
}

func TestQueryCapsLimitAtAPIMaximum(t *testing.T) {
	session, err := sources.NewSession(&sources.Keys{GoogleKey: "key", GoogleCX: "cx"}, 0, 5, 0, []string{"google"}, time.Second, "")
	require.NoError(t, err)
	session.RateLimits, err = ratelimit.NewMultiLimiter(context.Background(), &ratelimit.Options{IsUnlimited: true, Key: "google"})
	require.NoError(t, err)
	transport := &recordingTransport{}
	session.Client.HTTPClient.Transport = transport

	ch, err := (&Agent{}).Query(context.Background(), session, &sources.Query{Query: "site:example.com", Limit: 150})
	require.NoError(t, err)

	for result := range ch {
		require.NoError(t, result.Error)
	}
	require.Len(t, transport.starts, 10)
	require.Equal(t, "91", transport.starts[9])
}
