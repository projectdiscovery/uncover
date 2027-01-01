package searchapi

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/projectdiscovery/ratelimit"
	"github.com/projectdiscovery/uncover/sources"
	"github.com/stretchr/testify/require"
)

const (
	testKey    = "test-key"
	emptyPage  = `{"search_metadata":{"status":"Success"},"error":"Google didn't return any results."}`
	inlineData = "data:image/png;base64,iVBORw0KGgo="
)

// newTestSession points the agent at handler and lifts the 1 request/s default
// rate limit, so that pagination tests do not wait.
func newTestSession(t *testing.T, key string, handler http.HandlerFunc) *sources.Session {
	t.Helper()

	server := httptest.NewServer(handler)
	previousURL := baseURL
	baseURL = server.URL
	previousLimit := sources.DefaultRateLimits["searchapi"]
	sources.DefaultRateLimits["searchapi"] = &ratelimit.Options{Key: "searchapi", MaxCount: 1000, Duration: time.Second}
	t.Cleanup(func() {
		server.Close()
		baseURL = previousURL
		sources.DefaultRateLimits["searchapi"] = previousLimit
	})

	session, err := sources.NewSession(&sources.Keys{SearchApiKey: key}, 0, 1, 0, []string{"searchapi"}, time.Second, "")
	require.NoError(t, err)
	return session
}

// respond answers every request with the same status and body.
func respond(status int, body string) http.HandlerFunc {
	return func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(status)
		_, _ = fmt.Fprint(w, body)
	}
}

// fullPages answers every page with 10 results and counts the requests.
func fullPages(requests *atomic.Int32) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		requests.Add(1)
		rows := make([]map[string]any, 10)
		for i := range rows {
			rows[i] = map[string]any{"link": fmt.Sprintf("https://h%d.p%s.example/", i, r.URL.Query().Get("page"))}
		}
		_ = json.NewEncoder(w).Encode(map[string]any{"organic_results": rows})
	}
}

func collect(t *testing.T, session *sources.Session, query *sources.Query) ([]sources.Result, []error) {
	t.Helper()
	ch, err := (&Agent{}).Query(context.Background(), session, query)
	require.NoError(t, err)

	var results []sources.Result
	var errs []error
	for result := range ch {
		require.Equal(t, "searchapi", result.Source)
		if result.Error != nil {
			require.NotContains(t, result.Error.Error(), testKey)
			errs = append(errs, result.Error)
			continue
		}
		results = append(results, result)
	}
	return results, errs
}

func TestQueryRequest(t *testing.T) {
	requests := make(chan *http.Request, 1)
	session := newTestSession(t, testKey, func(w http.ResponseWriter, r *http.Request) {
		requests <- r
		_, _ = fmt.Fprint(w, emptyPage)
	})
	const query = `site:*.example.com "a & b" +login`
	results, errs := collect(t, session, &sources.Query{Query: query, Limit: 10})
	require.Empty(t, errs)
	require.Empty(t, results)

	r := <-requests
	require.Equal(t, http.MethodGet, r.Method)
	require.Equal(t, searchPath, r.URL.Path)
	require.Equal(t, "Bearer "+testKey, r.Header.Get("Authorization"))
	require.Equal(t, map[string][]string{"engine": {"google"}, "q": {query}, "page": {"1"}}, map[string][]string(r.URL.Query()))
}

func TestQueryPagination(t *testing.T) {
	tests := []struct {
		name     string
		query    string
		limit    int
		results  int
		requests int32
	}{
		{"limit below one page", "test", 3, 3, 1},
		{"limit on a page boundary", "test", 20, 20, 2},
		{"limit inside a page", "test", 25, 25, 3},
		{"no limit stops at the page cap", "test", 0, maxPages * 10, maxPages},
		{"excluded site stops at page 3", "test -site:example.com", 100, 30, 3},
		{"excluded website stops at page 3", "-website:example.com test", 100, 30, 3},
		{"site operator is not an exclusion", "site:my-site.example", 40, 40, 4},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			var requests atomic.Int32
			session := newTestSession(t, testKey, fullPages(&requests))
			results, errs := collect(t, session, &sources.Query{Query: tt.query, Limit: tt.limit})
			require.Empty(t, errs)
			require.Len(t, results, tt.results)
			require.Equal(t, tt.requests, requests.Load())
		})
	}
}

func TestQueryResults(t *testing.T) {
	session := newTestSession(t, testKey, func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Query().Get("page") != "1" {
			_, _ = fmt.Fprint(w, emptyPage)
			return
		}
		_, _ = fmt.Fprintf(w, `{"organic_results":[
			{"position":1,"title":"A","link":"https://a.example:8443/login","domain":"other.example",
			 "favicon":%[1]q,"thumbnail":%[1]q,"nested":{"images":[%[1]q,"keep"]}},
			{"position":2,"link":"https://www.google.com/goto?url=opaque","domain":"b.example"},
			{"position":3,"link":"https://www.google.com/goto?url=opaque"},
			{"position":4,"link":["odd"]},
			{"position":5,"link":"https://www.google.com/maps"}
		]}`, inlineData)
	})
	results, errs := collect(t, session, &sources.Query{Query: "test", Limit: 100})

	// The odd row is reported and does not lose the rows after it.
	require.Len(t, errs, 1)
	require.ErrorContains(t, errs[0], "invalid result")
	require.Len(t, results, 3)

	require.Equal(t, "a.example", results[0].Host)
	require.Equal(t, "https://a.example:8443/login", results[0].Url)
	require.Empty(t, results[0].IP)
	require.NotContains(t, results[0].RawData(), "data:image")
	require.JSONEq(t, `{"position":1,"title":"A","link":"https://a.example:8443/login","domain":"other.example","nested":{"images":["keep"]}}`, results[0].RawData())

	// A redirect is listed under the site Google shows, never under google.com.
	require.Equal(t, "b.example", results[1].Host)
	require.Equal(t, "https://www.google.com/goto?url=opaque", results[1].Url)
	require.Equal(t, "www.google.com", results[2].Host)
}

func TestQueryNoResults(t *testing.T) {
	for name, body := range map[string]string{
		"message": emptyPage,
		"no rows": `{"search_metadata":{"status":"Success"}}`,
	} {
		t.Run(name, func(t *testing.T) {
			results, errs := collect(t, newTestSession(t, testKey, respond(http.StatusOK, body)), &sources.Query{Query: "test", Limit: 10})
			require.Empty(t, errs)
			require.Empty(t, results)
		})
	}
}

func TestQueryErrors(t *testing.T) {
	tests := []struct {
		name   string
		status int
		body   string
		want   string
	}{
		{"bad key", http.StatusUnauthorized, `{"error":"Invalid API key."}`, "SEARCHAPI_API_KEY: Invalid API key."},
		{"rate limit", http.StatusTooManyRequests, `{"error":"Too many requests."}`, "(429): Too many requests."},
		{"server error without JSON", http.StatusBadGateway, `<html>`, "unexpected status code 502"},
		{"error in a 200", http.StatusOK, `{"error":"Search failed."}`, "search failed: Search failed."},
		{"200 without JSON", http.StatusOK, `<html>`, "invalid response"},
		{"long message", http.StatusBadRequest, `{"error":"` + strings.Repeat("x", 5000) + `"}`, strings.Repeat("x", 200) + "..."},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			results, errs := collect(t, newTestSession(t, testKey, respond(tt.status, tt.body)), &sources.Query{Query: "test", Limit: 10})
			require.Empty(t, results)
			require.Len(t, errs, 1)
			require.ErrorContains(t, errs[0], tt.want)
			require.Less(t, len(errs[0].Error()), 300)
		})
	}
}

// The timeout has to cover a body that stalls after the headers.
func TestQueryTimeout(t *testing.T) {
	session := newTestSession(t, testKey, func(w http.ResponseWriter, r *http.Request) {
		_, _ = fmt.Fprint(w, `{"organic_results":[`)
		w.(http.Flusher).Flush()
		<-r.Context().Done()
	})
	results, errs := collect(t, session, &sources.Query{Query: "test", Limit: 10})
	require.Empty(t, results)
	require.Len(t, errs, 1)
}

func TestQueryCancelled(t *testing.T) {
	var requests atomic.Int32
	session := newTestSession(t, testKey, fullPages(&requests))
	ctx, cancel := context.WithCancel(context.Background())
	ch, err := (&Agent{}).Query(ctx, session, &sources.Query{Query: "test"})
	require.NoError(t, err)
	<-ch
	cancel()
	require.Eventually(t, func() bool {
		select {
		case _, ok := <-ch:
			return !ok
		default:
			return false
		}
	}, 5*time.Second, time.Millisecond)
	require.LessOrEqual(t, requests.Load(), int32(2))
}

func TestQueryEmptyKey(t *testing.T) {
	session := newTestSession(t, "", func(http.ResponseWriter, *http.Request) {
		t.Error("request sent without a key")
	})
	_, err := (&Agent{}).Query(context.Background(), session, &sources.Query{Query: "test", Limit: 10})
	require.ErrorContains(t, err, "SEARCHAPI_API_KEY")
}
