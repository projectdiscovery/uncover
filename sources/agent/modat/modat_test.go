package modat

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"
	"time"

	"github.com/projectdiscovery/ratelimit"
	"github.com/projectdiscovery/uncover/sources"
	"github.com/stretchr/testify/require"
)

const testKey = "test-key"

// newTestSession points the agent at server and lifts the 1 request/s default
// rate limit, so that pagination tests do not wait.
func newTestSession(t *testing.T, server *httptest.Server, key string) *sources.Session {
	t.Helper()

	previousURL := baseURL
	baseURL = server.URL
	previousLimit := sources.DefaultRateLimits["modat"]
	sources.DefaultRateLimits["modat"] = &ratelimit.Options{Key: "modat", MaxCount: 1000, Duration: time.Second}
	t.Cleanup(func() {
		baseURL = previousURL
		sources.DefaultRateLimits["modat"] = previousLimit
	})

	session, err := sources.NewSession(&sources.Keys{ModatKey: key}, 0, 5, 0, []string{"modat"}, time.Second, "")
	require.NoError(t, err)
	return session
}

// decodeRequest checks what every search request must carry and returns its body.
func decodeRequest(t *testing.T, r *http.Request) SearchRequest {
	t.Helper()
	require.Equal(t, http.MethodPost, r.Method)
	require.Equal(t, searchPath, r.URL.Path)
	require.Equal(t, "Bearer "+testKey, r.Header.Get("Authorization"))
	require.Equal(t, "application/json", r.Header.Get("Content-Type"))
	var request SearchRequest
	require.NoError(t, json.NewDecoder(r.Body).Decode(&request))
	return request
}

func item(ip string, port int) map[string]any {
	return map[string]any{
		"ip":      ip,
		"service": map[string]any{"port": port, "protocol": "http", "transport": "tcp"},
		"fqdns":   []string{},
		"rdns":    []string{},
	}
}

func writePage(t *testing.T, w http.ResponseWriter, page, totalPages, totalRecords int, items []map[string]any) {
	t.Helper()
	w.Header().Set("Content-Type", "application/json")
	require.NoError(t, json.NewEncoder(w).Encode(map[string]any{
		"page_nr":       page,
		"total_pages":   totalPages,
		"total_records": totalRecords,
		"page":          items,
		"facets":        map[string]any{},
	}))
}

func collect(t *testing.T, session *sources.Session, query *sources.Query) ([]sources.Result, []error) {
	t.Helper()
	agent := &Agent{}
	ch, err := agent.Query(context.Background(), session, query)
	require.NoError(t, err)

	var results []sources.Result
	var errs []error
	for result := range ch {
		require.Equal(t, "modat", result.Source)
		if result.Error != nil {
			errs = append(errs, result.Error)
			continue
		}
		results = append(results, result)
	}
	return results, errs
}

func TestQuery_EmptyKey(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		t.Fatal("no request expected without a key")
	}))
	defer server.Close()

	agent := &Agent{}
	_, err := agent.Query(context.Background(), newTestSession(t, server, ""), &sources.Query{Query: "port=443"})
	require.Error(t, err)
}

func TestQuery_PaginatesUntilLastPage(t *testing.T) {
	var calls atomic.Int32
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls.Add(1)
		request := decodeRequest(t, r)
		require.Equal(t, `http.title~"Jenkins"`, request.Query)
		require.Equal(t, maxPageSize, request.PageSize)
		writePage(t, w, request.Page, 3, 6, []map[string]any{
			item(fmt.Sprintf("192.0.2.%d", request.Page), 80),
			item(fmt.Sprintf("192.0.2.%d", request.Page), 443),
		})
	}))
	defer server.Close()

	results, errs := collect(t, newTestSession(t, server, testKey), &sources.Query{Query: `http.title~"Jenkins"`})
	require.Empty(t, errs)
	require.Len(t, results, 6)
	require.Equal(t, int32(3), calls.Load())
	require.Equal(t, "192.0.2.3", results[5].IP)
	require.Equal(t, 443, results[5].Port)
}

func TestQuery_StopsAtLimit(t *testing.T) {
	tests := []struct {
		name             string
		limit            int
		expectedPageSize int
	}{
		{name: "limit below the minimum page size", limit: 3, expectedPageSize: minPageSize},
		{name: "limit within the page size bounds", limit: 15, expectedPageSize: 15},
		{name: "limit over two pages", limit: 150, expectedPageSize: maxPageSize},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			var calls atomic.Int32
			server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				calls.Add(1)
				request := decodeRequest(t, r)
				require.Equal(t, tt.expectedPageSize, request.PageSize)
				items := make([]map[string]any, request.PageSize)
				for i := range items {
					items[i] = item("198.51.100.1", 1000*request.Page+i)
				}
				writePage(t, w, request.Page, 50, 50*request.PageSize, items)
			}))
			defer server.Close()

			results, errs := collect(t, newTestSession(t, server, testKey), &sources.Query{Query: "port=443", Limit: tt.limit})
			require.Empty(t, errs)
			require.Len(t, results, tt.limit)
			expectedCalls := (tt.limit + tt.expectedPageSize - 1) / tt.expectedPageSize
			require.Equal(t, int32(expectedCalls), calls.Load())
		})
	}
}

func TestQuery_StopsOnEmptyPage(t *testing.T) {
	var calls atomic.Int32
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls.Add(1)
		request := decodeRequest(t, r)
		writePage(t, w, request.Page, 10, 100, nil)
	}))
	defer server.Close()

	results, errs := collect(t, newTestSession(t, server, testKey), &sources.Query{Query: "port=443"})
	require.Empty(t, errs)
	require.Empty(t, results)
	require.Equal(t, int32(1), calls.Load())
}

func TestQuery_MapsHostAndRaw(t *testing.T) {
	withFQDN := item("192.0.2.1", 8080)
	withFQDN["fqdns"] = []string{"jenkins.example.com", "ci.example.com"}
	withFQDN["rdns"] = []string{"host-1.example.net"}
	withRDNSOnly := item("192.0.2.2", 443)
	withRDNSOnly["rdns"] = []string{"host-2.example.net"}
	withoutName := item("2001:db8::1", 22)

	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		request := decodeRequest(t, r)
		writePage(t, w, request.Page, 1, 3, []map[string]any{withFQDN, withRDNSOnly, withoutName})
	}))
	defer server.Close()

	results, errs := collect(t, newTestSession(t, server, testKey), &sources.Query{Query: "port=443"})
	require.Empty(t, errs)
	require.Len(t, results, 3)

	require.Equal(t, "jenkins.example.com", results[0].Host)
	require.Equal(t, "host-2.example.net", results[1].Host)
	require.Equal(t, "", results[2].Host)
	require.Equal(t, "2001:db8::1", results[2].IP)
	require.Equal(t, 22, results[2].Port)

	var raw map[string]any
	require.NoError(t, json.Unmarshal(results[0].Raw, &raw))
	require.Equal(t, "192.0.2.1", raw["ip"])
}

func TestQuery_ReportsInvalidQuery(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusUnprocessableEntity)
		_, _ = w.Write([]byte(`{"errors":["Unsupported field(s) detected: http.titl"]}`))
	}))
	defer server.Close()

	results, errs := collect(t, newTestSession(t, server, testKey), &sources.Query{Query: "http.titl=foo"})
	require.Empty(t, results)
	require.Len(t, errs, 1)
	require.Contains(t, errs[0].Error(), "Unsupported field(s) detected: http.titl")
}

func TestQuery_ReportsValidationError(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusUnprocessableEntity)
		_, _ = w.Write([]byte(`{"detail":[{"type":"greater_than_equal","loc":["body","page_size"],"msg":"Input should be greater than or equal to 10"}]}`))
	}))
	defer server.Close()

	_, errs := collect(t, newTestSession(t, server, testKey), &sources.Query{Query: "port=443"})
	require.Len(t, errs, 1)
	require.Contains(t, errs[0].Error(), "Input should be greater than or equal to 10")
}

func TestQuery_ReportsUnauthorized(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusUnauthorized)
		_, _ = w.Write([]byte(`{"message":"invalid api key"}`))
	}))
	defer server.Close()

	_, errs := collect(t, newTestSession(t, server, testKey), &sources.Query{Query: "port=443"})
	require.Len(t, errs, 1)
	require.Contains(t, errs[0].Error(), "401")
	require.Contains(t, errs[0].Error(), "invalid api key")
}

func TestQuery_RetriesAfterRateLimit(t *testing.T) {
	var calls atomic.Int32
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		request := decodeRequest(t, r)
		if calls.Add(1) == 1 {
			w.Header().Set("Retry-After", "1")
			w.WriteHeader(http.StatusTooManyRequests)
			return
		}
		writePage(t, w, request.Page, 1, 1, []map[string]any{item("192.0.2.1", 443)})
	}))
	defer server.Close()

	start := time.Now()
	results, errs := collect(t, newTestSession(t, server, testKey), &sources.Query{Query: "port=443"})
	require.Empty(t, errs)
	require.Len(t, results, 1)
	require.Equal(t, int32(2), calls.Load())
	require.GreaterOrEqual(t, time.Since(start), time.Second)
}

func TestPageSizeFor(t *testing.T) {
	for limit, expected := range map[int]int{-1: 100, 0: 100, 1: 10, 10: 10, 42: 42, 100: 100, 1000: 100} {
		require.Equal(t, expected, pageSizeFor(limit), "limit %d", limit)
	}
}

func TestRetryAfter(t *testing.T) {
	require.Equal(t, 2*time.Second, retryAfter("2"))
	require.Equal(t, defaultRetryAfter, retryAfter(""))
	require.Equal(t, defaultRetryAfter, retryAfter("Wed, 21 Oct 2026 07:28:00 GMT"))
	require.Equal(t, maxRetryAfter, retryAfter("3600"))
}
