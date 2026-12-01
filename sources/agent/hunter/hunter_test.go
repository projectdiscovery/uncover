package hunter

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strconv"
	"sync/atomic"
	"testing"
	"time"

	"github.com/projectdiscovery/uncover/sources"
	"github.com/stretchr/testify/require"
)

// newHunterServer serves 100 rows per page over 2 pages and records the
// requested page_size values.
func newHunterServer(t *testing.T) (*httptest.Server, *[]int) {
	t.Helper()
	var requestedSizes []int
	var pages atomic.Int32
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		page, _ := strconv.Atoi(r.URL.Query().Get("page"))
		size, _ := strconv.Atoi(r.URL.Query().Get("page_size"))
		if size == 0 {
			size = 100
		}
		requestedSizes = append(requestedSizes, size)
		pages.Add(1)
		if page == 0 {
			page = 1
		}
		resp := Response{Code: http.StatusOK}
		resp.Data.Total = 200
		if page <= 2 {
			for i := 0; i < size; i++ {
				resp.Data.Arr = append(resp.Data.Arr, ResponseDataArr{IP: "1.2.3.4", Port: 8000 + i, Domain: "example.com"})
			}
		}
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(resp)
	}))
	t.Cleanup(server.Close)
	return server, &requestedSizes
}

func newTestSession(t *testing.T, server *httptest.Server) *sources.Session {
	t.Helper()

	originalURL := URL
	URL = server.URL + "/openApi/search?api-key=%s&search=%s&page=%d&page_size=%d&is_web=%d&start_time=%s&end_time=%s"
	t.Cleanup(func() { URL = originalURL })

	session, err := sources.NewSession(&sources.Keys{HunterToken: "token"}, 0, 5, 60, []string{"hunter"}, time.Second, "")
	require.NoError(t, err)
	return session
}

func collect(t *testing.T, session *sources.Session, limit int) []sources.Result {
	t.Helper()
	agent := &Agent{}
	ch, err := agent.Query(context.Background(), session, &sources.Query{Query: "test", Limit: limit})
	require.NoError(t, err)
	var results []sources.Result
	for res := range ch {
		require.NoError(t, res.Error)
		results = append(results, res)
	}
	return results
}

// A limit below the page size must cap both the request and the output.
func TestQueryEnforcesLimitBelowPageSize(t *testing.T) {
	server, sizes := newHunterServer(t)
	session := newTestSession(t, server)

	results := collect(t, session, 3)
	require.Len(t, results, 3, "limit must cap emitted rows")
	require.Equal(t, []int{3}, *sizes, "page_size should be clamped to the remaining limit")
}

// A limit spanning pages must emit exactly the limit, not a whole extra page.
func TestQueryEnforcesLimitAcrossPages(t *testing.T) {
	server, _ := newHunterServer(t)
	session := newTestSession(t, server)

	results := collect(t, session, 150)
	require.Len(t, results, 150, "limit must cap emitted rows across pages")
}
