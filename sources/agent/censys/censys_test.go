package censys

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

func endpoint(ip, hostname string, port int) map[string]interface{} {
	return map[string]interface{}{
		"ip":       ip,
		"hostname": hostname,
		"port":     port,
	}
}

func webpropertyHit(endpoints ...map[string]interface{}) map[string]interface{} {
	return map[string]interface{}{
		"webproperty_v1": map[string]interface{}{
			"extensions": map[string]interface{}{},
			"resource":   map[string]interface{}{"endpoints": endpoints},
		},
	}
}

func newTestSession(t *testing.T, server *httptest.Server) *sources.Session {
	t.Helper()

	original := ServerURL
	ServerURL = server.URL
	t.Cleanup(func() { ServerURL = original })

	session, err := sources.NewSession(&sources.Keys{CensysToken: "token", CensysOrgId: "org"}, 0, 5, 60, []string{"censys"}, time.Second, "")
	require.NoError(t, err)
	return session
}

// The limit applies to emitted results, not hits: one hit carries many
// endpoints, so counting hits over-reports beyond the requested limit.
func TestQueryLimitCountsEmittedResults(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]interface{}{
			"result": map[string]interface{}{
				"hits": []map[string]interface{}{
					webpropertyHit(endpoint("1.1.1.1", "a.example.com", 443), endpoint("2.2.2.2", "a.example.com", 443), endpoint("3.3.3.3", "a.example.com", 80)),
					webpropertyHit(endpoint("4.4.4.4", "b.example.com", 443), endpoint("5.5.5.5", "b.example.com", 443), endpoint("6.6.6.6", "b.example.com", 80)),
				},
				"total_hits": 2,
			},
		})
	}))
	t.Cleanup(server.Close)
	session := newTestSession(t, server)

	agent := &Agent{}
	ch, err := agent.Query(context.Background(), session, &sources.Query{Query: "web", Limit: 4})
	require.NoError(t, err)

	var results []sources.Result
	for res := range ch {
		require.NoError(t, res.Error)
		results = append(results, res)
	}
	require.Len(t, results, 4, "limit must cap emitted results, not hits")
}

// With no limit set the agent returns one full page and stops, rather than
// following the cursor through the whole result set.
func TestQueryWithoutLimitFetchesOnePage(t *testing.T) {
	var requests atomic.Int32
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		requests.Add(1)
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]interface{}{
			"result": map[string]interface{}{
				"hits": []map[string]interface{}{
					webpropertyHit(endpoint("1.1.1.1", "a.example.com", 443), endpoint("2.2.2.2", "a.example.com", 443)),
				},
				"total_hits":      100,
				"next_page_token": "next",
			},
		})
	}))
	t.Cleanup(server.Close)
	session := newTestSession(t, server)

	agent := &Agent{}
	ch, err := agent.Query(context.Background(), session, &sources.Query{Query: "web", Limit: 0})
	require.NoError(t, err)

	var results []sources.Result
	for res := range ch {
		require.NoError(t, res.Error)
		results = append(results, res)
	}
	require.Len(t, results, 2, "limit 0 must still return the full first page")
	require.Equal(t, int32(1), requests.Load(), "limit 0 must not page past the first page")
}

// A query can match assets that are not web properties; a host hit has no
// webproperty_v1 payload and must be skipped, not crash the run.
func TestQuerySkipsNonWebpropertyHits(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]interface{}{
			"result": map[string]interface{}{
				"hits": []map[string]interface{}{
					{"host_v1": map[string]interface{}{"resource": map[string]interface{}{"ip": "9.9.9.9"}}},
					webpropertyHit(endpoint("1.1.1.1", "a.example.com", 443)),
				},
				"total_hits": 2,
			},
		})
	}))
	t.Cleanup(server.Close)
	session := newTestSession(t, server)

	agent := &Agent{}
	ch, err := agent.Query(context.Background(), session, &sources.Query{Query: "web", Limit: 10})
	require.NoError(t, err)

	var results []sources.Result
	for res := range ch {
		require.NoError(t, res.Error)
		results = append(results, res)
	}
	require.Len(t, results, 1)
	require.Equal(t, "1.1.1.1", results[0].IP)
}

// A repeated next_page_token must terminate instead of paging indefinitely
// when hits emit no webproperty endpoints (or repeat before Limit is reached).
func TestQueryStopsOnRepeatedCursor(t *testing.T) {
	var requests atomic.Int32
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if requests.Add(1) > 4 {
			t.Errorf("repeated next_page_token caused unbounded paging (%d requests)", requests.Load())
			w.WriteHeader(http.StatusInternalServerError)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]interface{}{
			"result": map[string]interface{}{
				"hits": []map[string]interface{}{
					{"host_v1": map[string]interface{}{"resource": map[string]interface{}{"ip": "9.9.9.9"}}},
				},
				"total_hits":      100,
				"next_page_token": "loop",
			},
		})
	}))
	t.Cleanup(server.Close)
	session := newTestSession(t, server)

	agent := &Agent{}
	ch, err := agent.Query(context.Background(), session, &sources.Query{Query: "host", Limit: 10})
	require.NoError(t, err)

	var gotErr error
	for res := range ch {
		if res.Error != nil {
			gotErr = res.Error
		}
	}
	require.Error(t, gotErr)
	require.Contains(t, gotErr.Error(), "repeated next_page_token")
	require.Equal(t, int32(2), requests.Load())
}
