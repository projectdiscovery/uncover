package censys

import (
	"context"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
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

func newCensysTestSession(t *testing.T, server *httptest.Server) *sources.Session {
	t.Helper()
	serverURL, err := url.Parse(server.URL)
	require.NoError(t, err)
	httpClient := &http.Client{Transport: &hostRewriteTransport{scheme: serverURL.Scheme, host: serverURL.Host}}
	client := retryablehttp.NewWithHTTPClient(httpClient, retryablehttp.Options{RetryMax: 1})
	multiLimiter, err := ratelimit.NewMultiLimiter(context.Background(), &ratelimit.Options{IsUnlimited: true, Key: "default"})
	require.NoError(t, err)
	require.NoError(t, multiLimiter.Add(&ratelimit.Options{IsUnlimited: true, Key: "censys"}))
	return &sources.Session{
		Keys:       &sources.Keys{CensysToken: "test-key", CensysOrgId: "test-org"},
		Client:     client,
		RateLimits: multiLimiter,
	}
}

func collectCensysResults(t *testing.T, results chan sources.Result) []sources.Result {
	var got []sources.Result
	for result := range results {
		require.Nil(t, result.Error)
		got = append(got, result)
	}
	return got
}

// censysServer serves pages of 100 webproperty hits (one endpoint each) out
// of a fixed total, keyed by the page token: "" -> t2 -> t3 -> exhausted.
func censysServer(t *testing.T, total int, requests *int32) *httptest.Server {
	t.Helper()
	return httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		atomic.AddInt32(requests, 1)
		start := 0
		nextToken := ""
		// the SDK posts a JSON body carrying the page token
		body, _ := io.ReadAll(r.Body)
		switch {
		case strings.Contains(string(body), `"t2"`):
			start = 100
			nextToken = "t3"
		case strings.Contains(string(body), `"t3"`):
			start = 200
		default:
			nextToken = "t2"
		}
		if start >= total {
			_, _ = fmt.Fprint(w, `{"result":{"hits":[],"next_page_token":"","previous_page_token":"","query_duration_millis":1,"total_hits":300}}`)
			return
		}
		hits := ""
		for i := start; i < start+100 && i < total; i++ {
			if i > start {
				hits += ","
			}
			hits += fmt.Sprintf(`{"webproperty_v1":{"resource":{"endpoints":[{"ip":"10.0.0.%d","hostname":"host-%d.example.com","port":443,"http":{"uri":"http://host-%d.example.com/"}}]}}}`, i%254+1, i, i)
		}
		if start+100 >= total {
			nextToken = ""
		}
		w.Header().Set("Content-Type", "application/json")
		_, _ = fmt.Fprintf(w, `{"result":{"hits":[%s],"next_page_token":%q,"previous_page_token":"","query_duration_millis":1,"total_hits":%d}}`, hits, nextToken, total)
	}))
}

// With --limit 100 and pages of 100 hits, the agent must stop after the
// first page. Checking the limit against the count from before the current
// page was added, and only when it is exceeded, lets the agent emit up to
// two extra pages and burns API quota on requests whose results are never
// needed.
func TestCensysStopsAtLimit(t *testing.T) {
	var requests int32
	server := censysServer(t, 300, &requests)
	defer server.Close()

	agent := &Agent{}
	results, err := agent.Query(context.Background(), newCensysTestSession(t, server), &sources.Query{Query: "services.port=443", Limit: 100})
	require.NoError(t, err)

	got := collectCensysResults(t, results)
	require.Len(t, got, 100, "expected exactly one page of results for limit=100")
	require.Equal(t, int32(1), atomic.LoadInt32(&requests), "expected exactly one API request for limit=100")
}

// A search hit can be a host or a certificate, whose webproperty_v1 field is
// absent: indexing into it must skip the hit, not panic and kill the run.
func TestCensysSkipsNonWebpropertyHits(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = fmt.Fprint(w, `{"result":{"hits":[{"host_v1":{"resource":{"ip":"9.9.9.9"}}},{"webproperty_v1":{"resource":{"endpoints":[{"ip":"1.2.3.4","hostname":"ok.example.com","port":443}]}}},{"certificate_v1":{"resource":{"fingerprint_sha256":"abc"}}}],"next_page_token":"","previous_page_token":"","query_duration_millis":1,"total_hits":3}}`)
	}))
	defer server.Close()

	agent := &Agent{}
	results, err := agent.Query(context.Background(), newCensysTestSession(t, server), &sources.Query{Query: "x", Limit: 300})
	require.NoError(t, err)

	got := collectCensysResults(t, results)
	require.Len(t, got, 1, "host and certificate hits must be skipped, not crash the run")
	require.Equal(t, "ok.example.com", got[0].Host)
}
