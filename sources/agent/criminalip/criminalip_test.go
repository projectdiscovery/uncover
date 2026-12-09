package criminalip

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

func newCriminalIPTestSession(t *testing.T, server *httptest.Server) *sources.Session {
	t.Helper()
	serverURL, err := url.Parse(server.URL)
	require.NoError(t, err)
	httpClient := &http.Client{Transport: &hostRewriteTransport{scheme: serverURL.Scheme, host: serverURL.Host}}
	client := retryablehttp.NewWithHTTPClient(httpClient, retryablehttp.Options{RetryMax: 1})
	multiLimiter, err := ratelimit.NewMultiLimiter(context.Background(), &ratelimit.Options{IsUnlimited: true, Key: "default"})
	require.NoError(t, err)
	require.NoError(t, multiLimiter.Add(&ratelimit.Options{IsUnlimited: true, Key: "criminalip"}))
	return &sources.Session{
		Keys:       &sources.Keys{CriminalIPToken: "test-key"},
		Client:     client,
		RateLimits: multiLimiter,
	}
}

// With --limit equal to one page of results, the agent must stop after the
// first page: it stops only when the count exceeds the limit, so an exact
// multiple emits a whole extra page and spends an extra API request.
func TestCriminalIPStopsAtLimit(t *testing.T) {
	var requests int32
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		atomic.AddInt32(&requests, 1)
		offset, _ := strconv.Atoi(r.URL.Query().Get("offset"))
		rows := ""
		for i := 0; i < offsetStep; i++ {
			index := offset + i
			if index >= 30 {
				break
			}
			if i > 0 {
				rows += ","
			}
			rows += fmt.Sprintf(`{"ip_address":"10.0.0.%d","open_port_no":443,"hostname":"host-%d.example.com"}`, index%254+1, index)
		}
		w.Header().Set("Content-Type", "application/json")
		_, _ = fmt.Fprintf(w, `{"data":{"result":[%s],"count":%d,"search_keyword":"port:443"},"message":"success","status":200}`, rows, offsetStep)
	}))
	defer server.Close()

	agent := &Agent{}
	results, err := agent.Query(context.Background(), newCriminalIPTestSession(t, server), &sources.Query{Query: "port:443", Limit: offsetStep})
	require.NoError(t, err)

	var got []sources.Result
	for result := range results {
		require.Nil(t, result.Error)
		got = append(got, result)
	}
	require.Len(t, got, offsetStep, "expected exactly one page of results for limit=10")
	require.Equal(t, int32(1), atomic.LoadInt32(&requests), "expected exactly one API request for limit=10")
}

func TestCriminalIPCapsEmissionBelowPageSize(t *testing.T) {
	var requests int32
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		atomic.AddInt32(&requests, 1)
		offset, _ := strconv.Atoi(r.URL.Query().Get("offset"))
		rows := ""
		for i := 0; i < offsetStep; i++ {
			index := offset + i
			if index >= 30 {
				break
			}
			if i > 0 {
				rows += ","
			}
			rows += fmt.Sprintf(`{"ip_address":"10.0.0.%d","open_port_no":443,"hostname":"host-%d.example.com"}`, index%254+1, index)
		}
		w.Header().Set("Content-Type", "application/json")
		_, _ = fmt.Fprintf(w, `{"data":{"result":[%s],"count":%d,"search_keyword":"port:443"},"message":"success","status":200}`, rows, offsetStep)
	}))
	defer server.Close()

	agent := &Agent{}
	results, err := agent.Query(context.Background(), newCriminalIPTestSession(t, server), &sources.Query{Query: "port:443", Limit: 3})
	require.NoError(t, err)

	var got []sources.Result
	for result := range results {
		require.Nil(t, result.Error)
		got = append(got, result)
	}
	require.Len(t, got, 3, "expected emission to stop at the limit even mid-page")
	require.Equal(t, int32(1), atomic.LoadInt32(&requests))
}
