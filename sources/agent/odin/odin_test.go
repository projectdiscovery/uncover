package odin

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"
	"time"

	"github.com/projectdiscovery/uncover/sources"
	"github.com/stretchr/testify/require"
)

// With Limit == 0 (the SDK zero value, meaning unlimited) the agent must keep
// paging until the server-reported total is reached instead of stopping after
// the first page.
func TestQueryUnlimitedFetchesAllPages(t *testing.T) {
	var calls int32
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		page := atomic.AddInt32(&calls, 1)
		w.Header().Set("Content-Type", "application/json")
		resp := OdinResponse{Success: true}
		resp.Pagination.Total = 3
		resp.Pagination.Last = []float64{float64(page), 3}
		if page == 1 {
			resp.Data = []HostData{
				{IP: "1.1.1.1", Services: []Service{{Port: 80, Protocol: "tcp", Name: "http"}}},
				{IP: "1.1.1.2", Services: []Service{{Port: 443, Protocol: "tcp", Name: "https"}}},
			}
		} else {
			resp.Data = []HostData{
				{IP: "1.1.1.3", Services: []Service{{Port: 8080, Protocol: "tcp", Name: "http"}}},
			}
		}
		_ = json.NewEncoder(w).Encode(resp)
	}))
	t.Cleanup(ts.Close)

	originalURL := OdinAPIURL
	OdinAPIURL = ts.URL
	t.Cleanup(func() { OdinAPIURL = originalURL })

	session, err := sources.NewSession(&sources.Keys{OdinToken: "test-key"}, 0, 5, 60, []string{"odin"}, time.Second, "")
	require.NoError(t, err)

	ch, err := (&Agent{}).Query(context.Background(), session, &sources.Query{Query: "test", Limit: 0})
	require.NoError(t, err)

	var results []sources.Result
	for res := range ch {
		require.NoError(t, res.Error)
		results = append(results, res)
	}
	require.Len(t, results, 3, "Limit=0 must fetch every page, got %d results from %d requests", len(results), calls)
	require.Equal(t, int32(2), atomic.LoadInt32(&calls))
}
