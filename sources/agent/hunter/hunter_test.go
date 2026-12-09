package hunter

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
// paging instead of stopping after the first page.
func TestQueryUnlimitedFetchesAllPages(t *testing.T) {
	var calls int32
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		page := atomic.AddInt32(&calls, 1)
		w.Header().Set("Content-Type", "application/json")
		resp := Response{Code: http.StatusOK}
		resp.Data.Total = 3
		switch page {
		case 1:
			resp.Data.Arr = []ResponseDataArr{
				{IP: "1.1.1.1", Port: 80, Domain: "a.example.com"},
				{IP: "1.1.1.2", Port: 443, Domain: "b.example.com"},
			}
		case 2:
			resp.Data.Arr = []ResponseDataArr{
				{IP: "1.1.1.3", Port: 8080, Domain: "c.example.com"},
			}
		default:
			resp.Data.Arr = []ResponseDataArr{}
		}
		_ = json.NewEncoder(w).Encode(resp)
	}))
	t.Cleanup(ts.Close)

	originalURL := URL
	URL = ts.URL + "?api-key=%s&search=%s&page=%d&page_size=%d&is_web=%d&start_time=%s&end_time=%s"
	t.Cleanup(func() { URL = originalURL })

	session, err := sources.NewSession(&sources.Keys{HunterToken: "test-key"}, 0, 5, 60, []string{"hunter"}, time.Second, "")
	require.NoError(t, err)

	ch, err := (&Agent{}).Query(context.Background(), session, &sources.Query{Query: "test", Limit: 0})
	require.NoError(t, err)

	var results []sources.Result
	for res := range ch {
		require.NoError(t, res.Error)
		results = append(results, res)
	}
	require.Len(t, results, 3, "Limit=0 must fetch every page, got %d results from %d requests", len(results), calls)
}
