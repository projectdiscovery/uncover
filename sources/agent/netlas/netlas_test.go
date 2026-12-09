package netlas

import (
	"context"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strconv"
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

func newNetlasTestSession(t *testing.T, server *httptest.Server) *sources.Session {
	t.Helper()
	serverURL, err := url.Parse(server.URL)
	require.NoError(t, err)
	httpClient := &http.Client{Transport: &hostRewriteTransport{scheme: serverURL.Scheme, host: serverURL.Host}}
	client := retryablehttp.NewWithHTTPClient(httpClient, retryablehttp.Options{RetryMax: 1})
	multiLimiter, err := ratelimit.NewMultiLimiter(context.Background(), &ratelimit.Options{IsUnlimited: true, Key: "default"})
	require.NoError(t, err)
	require.NoError(t, multiLimiter.Add(&ratelimit.Options{IsUnlimited: true, Key: "netlas"}))
	return &sources.Session{
		Keys:       &sources.Keys{NetlasToken: "test-key"},
		Client:     client,
		RateLimits: multiLimiter,
	}
}

func collectNetlasResults(t *testing.T, results chan sources.Result) []sources.Result {
	var got []sources.Result
	for result := range results {
		require.Nil(t, result.Error)
		got = append(got, result)
	}
	return got
}

// With --limit 100 and pages of 100 items, the agent must stop after the
// first page. Checking the limit against the count from before the current
// page was added lets the agent emit up to two extra pages and burns API
// quota on requests whose results are never needed.
func TestNetlasStopsAtLimit(t *testing.T) {
	var requests int32
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		atomic.AddInt32(&requests, 1)
		start, _ := strconv.Atoi(r.URL.Query().Get("start"))
		const pageSize = 100
		items := ""
		for i := 0; i < pageSize; i++ {
			index := start + i
			if index >= 300 {
				break
			}
			if i > 0 {
				items += ","
			}
			items += fmt.Sprintf(`{"data":{"ip":"10.0.0.%d","port":443,"host":"host-%d.example.com"}}`, index%254+1, index)
		}
		w.Header().Set("Content-Type", "application/json")
		_, _ = fmt.Fprintf(w, `{"items":[%s],"took":1,"timestamp":1700000000}`, items)
	}))
	defer server.Close()

	agent := &Agent{}
	results, err := agent.Query(context.Background(), newNetlasTestSession(t, server), &sources.Query{Query: "port:443", Limit: 100})
	require.NoError(t, err)

	got := collectNetlasResults(t, results)
	require.Len(t, got, 100, "expected exactly one page of results for limit=100")
	require.Equal(t, int32(1), atomic.LoadInt32(&requests), "expected exactly one API request for limit=100")
}
