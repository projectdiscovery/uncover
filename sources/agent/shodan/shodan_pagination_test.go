package shodan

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

func newShodanTestSession(t *testing.T, server *httptest.Server) *sources.Session {
	t.Helper()
	serverURL, err := url.Parse(server.URL)
	require.NoError(t, err)
	httpClient := &http.Client{Transport: &hostRewriteTransport{scheme: serverURL.Scheme, host: serverURL.Host}}
	client := retryablehttp.NewWithHTTPClient(httpClient, retryablehttp.Options{RetryMax: 1})
	multiLimiter, err := ratelimit.NewMultiLimiter(context.Background(), &ratelimit.Options{IsUnlimited: true, Key: "default"})
	require.NoError(t, err)
	require.NoError(t, multiLimiter.Add(&ratelimit.Options{IsUnlimited: true, Key: "shodan"}))
	return &sources.Session{
		Keys:       &sources.Keys{Shodan: "test-key"},
		Client:     client,
		RateLimits: multiLimiter,
	}
}

// shodanServer serves pages of 100 matches each out of a fixed total.
// Requests beyond the available matches return an empty page.
func shodanServer(t *testing.T, total int, requests *int32) *httptest.Server {
	t.Helper()
	return httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		atomic.AddInt32(requests, 1)
		page := 1
		if value := r.URL.Query().Get("page"); value != "" {
			if _, err := fmt.Sscanf(value, "%d", &page); err != nil {
				http.Error(w, "invalid page", http.StatusBadRequest)
				return
			}
		}
		const pageSize = 100
		start := (page - 1) * pageSize
		matches := "["
		for i := start; i < start+pageSize && i < total; i++ {
			if i > start {
				matches += ","
			}
			matches += fmt.Sprintf(`{"ip_str":"10.0.0.%d","port":443,"hostnames":["host-%d.example.com"]}`, i%254+1, i)
		}
		matches += "]"
		w.Header().Set("Content-Type", "application/json")
		_, _ = fmt.Fprintf(w, `{"matches":%s,"total":%d}`, matches, total)
	}))
}

func collectShodanResults(t *testing.T, results chan sources.Result) []sources.Result {
	var got []sources.Result
	for result := range results {
		require.Nil(t, result.Error)
		got = append(got, result)
	}
	return got
}

// With --limit 100 and pages of 100 matches, the agent must stop after the
// first page: emitting a second page both overshoots the limit and wastes a
// paid API call.
func TestShodanStopsAtLimit(t *testing.T) {
	var requests int32
	server := shodanServer(t, 200, &requests)
	defer server.Close()

	agent := &Agent{}
	results, err := agent.Query(context.Background(), newShodanTestSession(t, server), &sources.Query{Query: "port:443", Limit: 100})
	require.NoError(t, err)

	got := collectShodanResults(t, results)
	require.Len(t, got, 100, "expected exactly one page of results for limit=100")
	require.Equal(t, int32(1), atomic.LoadInt32(&requests), "expected exactly one API request for limit=100")
}

// When the reported total is reached exactly, the agent must not fetch
// another page only to learn it is empty.
func TestShodanStopsAtTotal(t *testing.T) {
	var requests int32
	server := shodanServer(t, 100, &requests)
	defer server.Close()

	agent := &Agent{}
	results, err := agent.Query(context.Background(), newShodanTestSession(t, server), &sources.Query{Query: "port:443", Limit: 300})
	require.NoError(t, err)

	got := collectShodanResults(t, results)
	require.Len(t, got, 100)
	require.Equal(t, int32(1), atomic.LoadInt32(&requests), "expected no extra request once the reported total was reached")
}
