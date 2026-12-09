package fofa

import (
	"context"
	"encoding/base64"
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

func newFofaTestSession(t *testing.T, server *httptest.Server) *sources.Session {
	t.Helper()
	serverURL, err := url.Parse(server.URL)
	require.NoError(t, err)
	httpClient := &http.Client{Transport: &hostRewriteTransport{scheme: serverURL.Scheme, host: serverURL.Host}}
	client := retryablehttp.NewWithHTTPClient(httpClient, retryablehttp.Options{RetryMax: 1})
	multiLimiter, err := ratelimit.NewMultiLimiter(context.Background(), &ratelimit.Options{IsUnlimited: true, Key: "default"})
	require.NoError(t, err)
	require.NoError(t, multiLimiter.Add(&ratelimit.Options{IsUnlimited: true, Key: "fofa"}))
	return &sources.Session{
		Keys:       &sources.Keys{FofaEmail: "test@example.com", FofaKey: "test-key"},
		Client:     client,
		RateLimits: multiLimiter,
	}
}

func collectFofaResults(t *testing.T, results chan sources.Result) []sources.Result {
	var got []sources.Result
	for result := range results {
		require.Nil(t, result.Error)
		got = append(got, result)
	}
	return got
}

// The qbase64 parameter must carry the base64 encoded query through URL
// transport unchanged: standard base64 output can contain '+', which a
// server decodes as a space when it appears unescaped in a query string.
func TestFofaBase64QuerySurvivesURLTransport(t *testing.T) {
	// A non-ASCII query whose standard base64 encoding contains '+':
	// base64("header=\"中>\"") == "aGVhZGVyPSLkuK0+Ig==".
	// (ASCII-only input can never produce '+' or '/', which is why this bug
	// only bites non-ASCII queries, e.g. Chinese body text on fofa.)
	query := `header="中>"`

	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		encoded := r.URL.Query().Get("qbase64")
		decoded, err := base64.StdEncoding.DecodeString(encoded)
		if err != nil {
			w.WriteHeader(http.StatusBadRequest)
			_, _ = fmt.Fprintf(w, `{"error":true,"errmsg":"invalid qbase64: %v"}`, err)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		// echo the decoded query back in a valid row field for the assertion
		_, _ = fmt.Fprintf(w, `{"error":false,"errmsg":"","mode":"list","page":1,"query":%q,"results":[["1.2.3.4","443",%q]],"size":1}`, query, string(decoded))
	}))
	defer server.Close()

	agent := &Agent{}
	results, err := agent.Query(context.Background(), newFofaTestSession(t, server), &sources.Query{Query: query, Limit: 300})
	require.NoError(t, err)

	got := collectFofaResults(t, results)
	require.Len(t, got, 1)
	require.Equal(t, query, got[0].Host, "server received a corrupted query: standard base64 must be URL-escaped")
}

// Rows returned by the API with fewer fields than requested must be skipped
// instead of panicking on unchecked indexing.
func TestFofaSkipsShortRows(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = fmt.Fprint(w, `{"error":false,"errmsg":"","mode":"list","page":1,"query":"x","results":[["1.1.1.1","80","a.example.com"],["2.2.2.2"],[],["3.3.3.3","443","b.example.com"]],"size":3}`)
	}))
	defer server.Close()

	agent := &Agent{}
	results, err := agent.Query(context.Background(), newFofaTestSession(t, server), &sources.Query{Query: "x", Limit: 300})
	require.NoError(t, err)

	got := collectFofaResults(t, results)
	require.Len(t, got, 2, "short rows must be skipped, not crash the run")
	require.Equal(t, "1.1.1.1", got[0].IP)
	require.Equal(t, "3.3.3.3", got[1].IP)
}

// When the number of fetched results reaches the reported total exactly, the
// agent must not fetch another page only to learn it is empty (every fofa
// request costs paid quota).
func TestFofaStopsAtReportedTotal(t *testing.T) {
	var requests int32
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		atomic.AddInt32(&requests, 1)
		page, _ := strconv.Atoi(r.URL.Query().Get("page"))
		w.Header().Set("Content-Type", "application/json")
		rows := ""
		for i := 0; i < 100; i++ {
			index := (page-1)*100 + i
			if index >= 200 {
				break
			}
			if i > 0 {
				rows += ","
			}
			rows += fmt.Sprintf(`["10.0.0.%d","443","host-%d.example.com"]`, index%254+1, index)
		}
		_, _ = fmt.Fprintf(w, `{"error":false,"errmsg":"","mode":"list","page":%d,"query":"x","results":[%s],"size":200}`, page, rows)
	}))
	defer server.Close()

	agent := &Agent{}
	results, err := agent.Query(context.Background(), newFofaTestSession(t, server), &sources.Query{Query: "x", Limit: 1000})
	require.NoError(t, err)

	got := collectFofaResults(t, results)
	require.Len(t, got, 200)
	require.Equal(t, int32(2), atomic.LoadInt32(&requests), "expected the agent to stop once the reported total of 200 was fetched")
}
