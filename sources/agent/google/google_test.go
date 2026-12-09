package google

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

func newGoogleTestSession(t *testing.T, server *httptest.Server) *sources.Session {
	t.Helper()
	serverURL, err := url.Parse(server.URL)
	require.NoError(t, err)
	httpClient := &http.Client{Transport: &hostRewriteTransport{scheme: serverURL.Scheme, host: serverURL.Host}}
	client := retryablehttp.NewWithHTTPClient(httpClient, retryablehttp.Options{RetryMax: 1})
	multiLimiter, err := ratelimit.NewMultiLimiter(context.Background(), &ratelimit.Options{IsUnlimited: true, Key: "default"})
	require.NoError(t, err)
	require.NoError(t, multiLimiter.Add(&ratelimit.Options{IsUnlimited: true, Key: "google"}))
	return &sources.Session{
		Keys:       &sources.Keys{GoogleKey: "test-key", GoogleCX: "test-cx"},
		Client:     client,
		RateLimits: multiLimiter,
	}
}

func collectGoogleResults(t *testing.T, results chan sources.Result) []sources.Result {
	var got []sources.Result
	for result := range results {
		require.Nil(t, result.Error)
		got = append(got, result)
	}
	return got
}

// googleServer serves num results starting at the 1-based start index, like
// the Custom Search API: result links encode their global index so tests can
// detect overlapping or missing pages. indexTotal is the corpus size.
func googleServer(t *testing.T, indexTotal int, requests *int32, starts *[]int) *httptest.Server {
	t.Helper()
	return httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		atomic.AddInt32(requests, 1)
		start, _ := strconv.Atoi(r.URL.Query().Get("start"))
		num, _ := strconv.Atoi(r.URL.Query().Get("num"))
		*starts = append(*starts, start)
		items := ""
		for i := 0; i < num; i++ {
			index := start + i
			if index > indexTotal {
				break
			}
			if i > 0 {
				items += ","
			}
			items += fmt.Sprintf(`{"link":"http://example.com/result-%d"}`, index)
		}
		w.Header().Set("Content-Type", "application/json")
		_, _ = fmt.Fprintf(w, `{"items":[%s]}`, items)
	}))
}

// With --limit 10 and a page size of 10, the agent must stop after the first
// page instead of fetching and emitting a second one.
func TestGoogleStopsAtLimit(t *testing.T) {
	var requests int32
	var starts []int
	server := googleServer(t, 100, &requests, &starts)
	defer server.Close()

	agent := &Agent{}
	results, err := agent.Query(context.Background(), newGoogleTestSession(t, server), &sources.Query{Query: "projectdiscovery", Limit: 10})
	require.NoError(t, err)

	got := collectGoogleResults(t, results)
	require.Len(t, got, 10, "expected exactly one page of results for limit=10")
	require.Equal(t, int32(1), atomic.LoadInt32(&requests), "expected exactly one API request for limit=10")
}

// The Custom Search API paginates by result index: with num=10 the start
// parameter must advance 1, 11, 21, ... Advancing it by one refetches
// overlapping pages and emits duplicates.
func TestGooglePaginationAdvancesByPageSize(t *testing.T) {
	var requests int32
	var starts []int
	server := googleServer(t, 100, &requests, &starts)
	defer server.Close()

	agent := &Agent{}
	results, err := agent.Query(context.Background(), newGoogleTestSession(t, server), &sources.Query{Query: "projectdiscovery", Limit: 30})
	require.NoError(t, err)

	got := collectGoogleResults(t, results)
	require.Len(t, got, 30)
	require.Equal(t, []int{1, 11, 21}, starts, "start must advance by the page size")

	seen := map[string]struct{}{}
	for _, result := range got {
		_, duplicate := seen[result.Url]
		require.False(t, duplicate, "duplicate result emitted: %s", result.Url)
		seen[result.Url] = struct{}{}
	}
}
