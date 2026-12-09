package nerdydata

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/projectdiscovery/uncover/sources"
	"github.com/stretchr/testify/require"
)

// With Limit == 0 (the SDK zero value, meaning unlimited) the agent must keep
// following next_page cursors instead of returning no results at all.
func TestQueryUnlimitedFetchesAllPages(t *testing.T) {
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		if r.URL.Query().Get("page") == "" {
			_ = json.NewEncoder(w).Encode(Response{
				Total:    3,
				NextPage: "cursor2",
				Sites: []Site{
					{Domain: "a.example.com", URL: "https://a.example.com"},
					{Domain: "b.example.com", URL: "https://b.example.com"},
				},
			})
			return
		}
		_ = json.NewEncoder(w).Encode(Response{
			Total: 3,
			Sites: []Site{
				{Domain: "c.example.com", URL: "https://c.example.com"},
			},
		})
	}))
	t.Cleanup(ts.Close)

	originalBase := baseURL
	baseURL = ts.URL
	t.Cleanup(func() { baseURL = originalBase })

	session, err := sources.NewSession(&sources.Keys{NerdyDataToken: "test-key"}, 0, 5, 60, []string{"nerdydata"}, time.Second, "")
	require.NoError(t, err)

	ch, err := (&Agent{}).Query(context.Background(), session, &sources.Query{Query: "test", Limit: 0})
	require.NoError(t, err)

	var results []sources.Result
	for res := range ch {
		require.NoError(t, res.Error)
		results = append(results, res)
	}
	require.Len(t, results, 3, "Limit=0 must follow every cursor page, got %d results", len(results))
}
