package shodanidb

import (
	"context"
	"fmt"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"
	"time"

	"github.com/projectdiscovery/uncover/sources"
	"github.com/stretchr/testify/require"
)

// queryAll runs the agent against a local server that knows two ports and two
// hostnames for every address, and returns the results and the request count.
func queryAll(t *testing.T, query *sources.Query) ([]sources.Result, int32) {
	t.Helper()
	var requests atomic.Int32
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		requests.Add(1)
		_, _ = fmt.Fprintf(w, `{"ip":%q,"ports":[80,443],"hostnames":["a.example","b.example"]}`, r.URL.Path[1:])
	}))
	t.Cleanup(ts.Close)

	originalURL := URL
	URL = ts.URL + "/%s"
	t.Cleanup(func() { URL = originalURL })

	session, err := sources.NewSession(&sources.Keys{}, 0, 5, 600, []string{"shodan-idb"}, time.Second, "")
	require.NoError(t, err)

	ch, err := (&Agent{}).Query(context.Background(), session, query)
	require.NoError(t, err)
	var results []sources.Result
	for result := range ch {
		require.NoError(t, result.Error)
		results = append(results, result)
	}
	return results, requests.Load()
}

// ports returns the different ip:port pairs of the results.
func ports(results []sources.Result) map[string]struct{} {
	pairs := map[string]struct{}{}
	for _, result := range results {
		pairs[result.IpPort()] = struct{}{}
	}
	return pairs
}

func TestQueryStopsAtTheLimit(t *testing.T) {
	// two ports per address, so the second address completes the limit
	results, requests := queryAll(t, &sources.Query{Query: "192.0.2.0/28", Limit: 3})
	require.Len(t, ports(results), 3)
	require.EqualValues(t, 2, requests, "addresses after the limit must not be requested")
}

func TestQueryCountsAPortWithHostnamesOnce(t *testing.T) {
	results, _ := queryAll(t, &sources.Query{Query: "192.0.2.1", Limit: 2})
	require.Len(t, ports(results), 2)
	var rows []string
	for _, result := range results {
		rows = append(rows, fmt.Sprintf("%d %s", result.Port, result.Host))
	}
	require.Equal(t, []string{"80 ", "80 a.example", "80 b.example", "443 ", "443 a.example", "443 b.example"}, rows,
		"one row without a hostname and one per hostname")
}

func TestQueryWithNoLimitReturnsTheWholeRange(t *testing.T) {
	results, requests := queryAll(t, &sources.Query{Query: "192.0.2.0/30"})
	require.Len(t, ports(results), 8)
	require.EqualValues(t, 4, requests)
}
