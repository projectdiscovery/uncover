package publicwww

import (
	"context"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/url"
	"sync/atomic"
	"testing"

	"github.com/projectdiscovery/ratelimit"
	"github.com/projectdiscovery/retryablehttp-go"
	"github.com/projectdiscovery/uncover/sources"
	"github.com/stretchr/testify/require"
)

// hostRewriteTransport rewrites every request to the mock server while
// keeping the original path and query string, so tests can exercise the
// agent's hardcoded API URL end to end.
type hostRewriteTransport struct {
	scheme string
	host   string
}

func (t *hostRewriteTransport) RoundTrip(req *http.Request) (*http.Response, error) {
	cloned := req.Clone(req.Context())
	cloned.URL.Scheme = t.scheme
	cloned.URL.Host = t.host
	return http.DefaultTransport.RoundTrip(cloned)
}

func newPublicWWWTestSession(t *testing.T, server *httptest.Server) *sources.Session {
	t.Helper()
	serverURL, err := url.Parse(server.URL)
	require.NoError(t, err)
	httpClient := &http.Client{Transport: &hostRewriteTransport{scheme: serverURL.Scheme, host: serverURL.Host}}
	client := retryablehttp.NewWithHTTPClient(httpClient, retryablehttp.Options{RetryMax: 1})
	multiLimiter, err := ratelimit.NewMultiLimiter(context.Background(), &ratelimit.Options{IsUnlimited: true, Key: "default"})
	require.NoError(t, err)
	require.NoError(t, multiLimiter.Add(&ratelimit.Options{IsUnlimited: true, Key: "publicwww"}))
	return &sources.Session{
		Keys:       &sources.Keys{PublicwwwToken: "test-key"},
		Client:     client,
		RateLimits: multiLimiter,
	}
}

// The export endpoint returns the full result set in a single response and
// the request carries no pagination parameter, so the agent must fetch it
// exactly once: refetching the same URL re-emits the same rows until the
// limit is passed, multiplying results and API calls.
func TestPublicwwwFetchesOnce(t *testing.T) {
	var requests int32
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		atomic.AddInt32(&requests, 1)
		w.Header().Set("Content-Type", "text/plain")
		for i := 0; i < 50; i++ {
			_, _ = fmt.Fprintf(w, "http://site-%d.example.com/\n", i)
		}
	}))
	defer server.Close()

	agent := &Agent{}
	results, err := agent.Query(context.Background(), newPublicWWWTestSession(t, server), &sources.Query{Query: "jquery", Limit: 200})
	require.NoError(t, err)

	var got []sources.Result
	for result := range results {
		require.Nil(t, result.Error)
		got = append(got, result)
	}
	require.Len(t, got, 50, "expected each exported row exactly once")
	require.Equal(t, int32(1), atomic.LoadInt32(&requests), "expected exactly one API request")

	seen := map[string]struct{}{}
	for _, result := range got {
		_, duplicate := seen[result.Url]
		require.False(t, duplicate, "duplicate result emitted: %s", result.Url)
		seen[result.Url] = struct{}{}
	}
}
