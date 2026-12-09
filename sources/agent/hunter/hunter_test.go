package hunter

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strconv"
	"sync/atomic"
	"testing"
	"time"

	"github.com/projectdiscovery/uncover/sources"
	"github.com/stretchr/testify/require"
)

// newHunterServer serves up to 200 rows over numbered pages and records the
// requested page_size values. Each row's port is 8000 plus its position in
// the overall result set.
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
		for i := (page - 1) * size; i < page*size && i < resp.Data.Total; i++ {
			resp.Data.Arr = append(resp.Data.Arr, ResponseDataArr{IP: "1.2.3.4", Port: 8000 + i, Domain: "example.com"})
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
	server, sizes := newHunterServer(t)
	session := newTestSession(t, server)

	results := collect(t, session, 150)
	require.Len(t, results, 150, "limit must cap emitted rows across pages")
	require.Equal(t, []int{100, 100}, *sizes, "page_size must stay constant so page boundaries do not shift")
	for i, res := range results {
		require.Equal(t, 8000+i, res.Port, "rows must be the first 150 of the result set without repeats")
	}
}

// Without a limit every page is requested at the full page size.
func TestQueryWithoutLimit(t *testing.T) {
	server, sizes := newHunterServer(t)
	session := newTestSession(t, server)

	results := collect(t, session, 0)
	require.Len(t, results, 200)
	require.Equal(t, []int{100, 100, 100}, *sizes)
}

func TestHunterQueryAPIError(t *testing.T) {
	// Hunter reports an invalid key or an exhausted quota with HTTP 200 and
	// the failure in the body code.
	for name, body := range map[string]string{
		"msg":     `{"code":401,"msg":"invalid token","data":null}`,
		"message": `{"code":401,"message":"invalid token","data":null}`,
	} {
		t.Run(name, func(t *testing.T) {
			ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				_, _ = fmt.Fprint(w, body)
			}))
			defer ts.Close()

			originalURL := URL
			URL = ts.URL + "?api-key=%s&search=%s&page=%d&page_size=%d&is_web=%d&start_time=%s&end_time=%s"
			defer func() { URL = originalURL }()

			keys := &sources.Keys{HunterToken: "test-hunter-key"}
			session, err := sources.NewSession(keys, 1, 5, 0, []string{"hunter"}, time.Second, "")
			require.NoError(t, err)

			ch, err := (&Agent{}).Query(context.Background(), session, &sources.Query{Query: "ip=\"1.1.1.1\"", Limit: 10})
			require.NoError(t, err)

			var results []sources.Result
			for result := range ch {
				results = append(results, result)
			}
			require.Len(t, results, 1)
			require.EqualError(t, results[0].Error, "hunter error (code 401): invalid token")
			require.Equal(t, "hunter", results[0].Source)
		})
	}
}
