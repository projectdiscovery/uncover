package daydaymap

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
		resp := DaydaymapResponse{Code: http.StatusOK, Data: DaydaymapData{Total: 3}}
		if page == 1 {
			resp.Data.List = []DaydaymapResult{
				{"ip": "1.1.1.1", "port": float64(80), "domain": "a.example.com"},
				{"ip": "1.1.1.2", "port": float64(443), "domain": "b.example.com"},
			}
		} else {
			resp.Data.List = []DaydaymapResult{
				{"ip": "1.1.1.3", "port": float64(8080), "domain": "c.example.com"},
			}
		}
		_ = json.NewEncoder(w).Encode(resp)
	}))
	t.Cleanup(ts.Close)

	originalURL := URL
	URL = ts.URL
	t.Cleanup(func() { URL = originalURL })

	session, err := sources.NewSession(&sources.Keys{Daydaymap: "test-key"}, 0, 5, 60, []string{"daydaymap"}, time.Second, "")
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
