package quake

import (
	"context"
	"encoding/json"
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

func newQuakeTestSession(t *testing.T, server *httptest.Server) *sources.Session {
	t.Helper()
	serverURL, err := url.Parse(server.URL)
	require.NoError(t, err)
	httpClient := &http.Client{Transport: &hostRewriteTransport{scheme: serverURL.Scheme, host: serverURL.Host}}
	client := retryablehttp.NewWithHTTPClient(httpClient, retryablehttp.Options{RetryMax: 1})
	multiLimiter, err := ratelimit.NewMultiLimiter(context.Background(), &ratelimit.Options{IsUnlimited: true, Key: "default"})
	require.NoError(t, err)
	require.NoError(t, multiLimiter.Add(&ratelimit.Options{IsUnlimited: true, Key: "quake"}))
	return &sources.Session{
		Keys:       &sources.Keys{QuakeToken: "test-key"},
		Client:     client,
		RateLimits: multiLimiter,
	}
}

func collectQuakeResults(t *testing.T, results chan sources.Result) []sources.Result {
	var got []sources.Result
	for result := range results {
		require.Nil(t, result.Error)
		got = append(got, result)
	}
	return got
}

// With --limit 100 and pages of 100 results, the agent must stop after the
// first page. Checking the limit against the count from before the current
// page was added lets the agent emit up to two extra pages and burns paid
// quota on requests whose results are never needed.
func TestQuakeStopsAtLimit(t *testing.T) {
	var requests int32
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		atomic.AddInt32(&requests, 1)
		var request Request
		require.NoError(t, json.NewDecoder(r.Body).Decode(&request))
		data := ""
		for i := 0; i < request.Size; i++ {
			index := request.Start + i
			if index >= 300 {
				break
			}
			if i > 0 {
				data += ","
			}
			data += fmt.Sprintf(`{"ip":"10.0.0.%d","port":443,"hostname":"host-%d.example.com"}`, index%254+1, index)
		}
		count := request.Size
		if remaining := 300 - request.Start; remaining < count {
			count = remaining
		}
		if count < 0 {
			count = 0
		}
		w.Header().Set("Content-Type", "application/json")
		_, _ = fmt.Fprintf(w, `{"code":0,"message":"Successful","data":[%s],"meta":{"pagination":{"count":%d,"page_index":%d,"page_size":%d,"total":300}}}`, data, count, request.Start/request.Size, request.Size)
	}))
	defer server.Close()

	agent := &Agent{}
	results, err := agent.Query(context.Background(), newQuakeTestSession(t, server), &sources.Query{Query: "service:http", Limit: 100})
	require.NoError(t, err)

	got := collectQuakeResults(t, results)
	require.Len(t, got, 100, "expected exactly one page of results for limit=100")
	require.Equal(t, int32(1), atomic.LoadInt32(&requests), "expected exactly one API request for limit=100")
}
