package hunterhow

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

func newHunterHowTestSession(t *testing.T, server *httptest.Server) *sources.Session {
	t.Helper()
	serverURL, err := url.Parse(server.URL)
	require.NoError(t, err)
	httpClient := &http.Client{Transport: &hostRewriteTransport{scheme: serverURL.Scheme, host: serverURL.Host}}
	client := retryablehttp.NewWithHTTPClient(httpClient, retryablehttp.Options{RetryMax: 1})
	multiLimiter, err := ratelimit.NewMultiLimiter(context.Background(), &ratelimit.Options{IsUnlimited: true, Key: "default"})
	require.NoError(t, err)
	require.NoError(t, multiLimiter.Add(&ratelimit.Options{IsUnlimited: true, Key: "hunterhow"}))
	return &sources.Session{
		Keys:       &sources.Keys{HunterHowToken: "test-key"},
		Client:     client,
		RateLimits: multiLimiter,
	}
}

func collectHunterHowResults(t *testing.T, results chan sources.Result) []sources.Result {
	var got []sources.Result
	for result := range results {
		require.Nil(t, result.Error)
		got = append(got, result)
	}
	return got
}

// With --limit 100 and pages of 100 entries, the agent must stop after the
// first page instead of fetching and emitting a second one.
func TestHunterHowStopsAtLimit(t *testing.T) {
	var requests int32
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		atomic.AddInt32(&requests, 1)
		page, _ := strconv.Atoi(r.URL.Query().Get("page"))
		list := ""
		for i := 0; i < 100; i++ {
			index := (page-1)*100 + i
			if index >= 300 {
				break
			}
			if i > 0 {
				list += ","
			}
			list += fmt.Sprintf(`{"domain":"host-%d.example.com","ip":"10.0.0.%d","port":443}`, index, index%254+1)
		}
		w.Header().Set("Content-Type", "application/json")
		_, _ = fmt.Fprintf(w, `{"code":200,"data":{"list":[%s],"total":300},"message":"success"}`, list)
	}))
	defer server.Close()

	agent := &Agent{}
	results, err := agent.Query(context.Background(), newHunterHowTestSession(t, server), &sources.Query{Query: `domain="example.com"`, Limit: 100})
	require.NoError(t, err)

	got := collectHunterHowResults(t, results)
	require.Len(t, got, 100, "expected exactly one page of results for limit=100")
	require.Equal(t, int32(1), atomic.LoadInt32(&requests), "expected exactly one API request for limit=100")
}

// The query parameter carries the base64 encoded search query: standard
// base64 output can contain '+', which a server decodes as a space when it
// appears unescaped in a query string.
func TestHunterHowBase64QuerySurvivesURLTransport(t *testing.T) {
	// A non-ASCII query whose standard base64 encoding contains '+':
	// base64("header=\"中>\"") == "aGVhZGVyPSLkuK0+Ig==".
	// (ASCII-only input can never produce '+' or '/', which is why this bug
	// only bites non-ASCII queries.)
	query := `header="中>"`

	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		encoded := r.URL.Query().Get("query")
		decoded, err := base64.StdEncoding.DecodeString(encoded)
		if err != nil || string(decoded) != query {
			w.Header().Set("Content-Type", "application/json")
			_, _ = fmt.Fprintf(w, `{"code":400,"data":{"list":[],"total":0},"message":"corrupted query: got %q"}`, string(decoded))
			return
		}
		if r.URL.Query().Get("page") != "1" {
			w.Header().Set("Content-Type", "application/json")
			_, _ = fmt.Fprint(w, `{"code":200,"data":{"list":[],"total":1},"message":"success"}`)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_, _ = fmt.Fprint(w, `{"code":200,"data":{"list":[{"domain":"ok.example.com","ip":"1.2.3.4","port":443}],"total":1},"message":"success"}`)
	}))
	defer server.Close()

	agent := &Agent{}
	results, err := agent.Query(context.Background(), newHunterHowTestSession(t, server), &sources.Query{Query: query, Limit: 300})
	require.NoError(t, err)

	got := collectHunterHowResults(t, results)
	require.Len(t, got, 1, "server received a corrupted query: standard base64 must be URL-escaped")
	require.Equal(t, "ok.example.com", got[0].Host)
}
