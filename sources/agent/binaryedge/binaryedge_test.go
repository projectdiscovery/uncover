package binaryedge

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

func eventRows(start, count int) []BinaryedgeEvent {
	events := make([]BinaryedgeEvent, 0, count)
	for i := start; i < start+count; i++ {
		events = append(events, BinaryedgeEvent{
			Port: 8000 + i,
			Results: []BinaryedgeResult{{
				Target: BinaryedgeTarget{IP: "1.2.3.4", Port: 8000 + i, Protocol: "tcp"},
			}},
		})
	}
	return events
}

// newBinaryedgeServer serves page 1 and page 2 of results; page 3 is empty.
func newBinaryedgeServer(t *testing.T, page1Rows, page2Rows int) (*httptest.Server, *atomic.Int32) {
	t.Helper()
	var pages atomic.Int32
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		pages.Add(1)
		page, _ := strconv.Atoi(r.URL.Query().Get("page"))
		if page == 0 {
			page = 1
		}
		resp := BinaryedgeResponse{Total: page1Rows + page2Rows, Query: "1.2.3.4"}
		switch page {
		case 1:
			resp.Events = eventRows(0, page1Rows)
		case 2:
			resp.Events = eventRows(page1Rows, page2Rows)
		}
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(resp)
	}))
	t.Cleanup(server.Close)
	return server, &pages
}

func newTestSession(t *testing.T, server *httptest.Server) *sources.Session {
	t.Helper()

	originalURL := URL
	URL = server.URL + "/v2/query/ip/%s"
	t.Cleanup(func() { URL = originalURL })

	session, err := sources.NewSession(&sources.Keys{BinaryEdgeToken: "token"}, 0, 5, 60, []string{"binaryedge"}, time.Second, "")
	require.NoError(t, err)
	return session
}

func collect(t *testing.T, session *sources.Session, limit int) []sources.Result {
	t.Helper()
	agent := &Agent{}
	ch, err := agent.Query(context.Background(), session, &sources.Query{Query: "1.2.3.4", Limit: limit})
	require.NoError(t, err)
	var results []sources.Result
	for res := range ch {
		require.NoError(t, res.Error)
		results = append(results, res)
	}
	return results
}

// The endpoint is paginated; everything past page 1 must not be lost.
func TestQueryFetchesAllPages(t *testing.T) {
	server, pages := newBinaryedgeServer(t, 3, 2)
	session := newTestSession(t, server)

	results := collect(t, session, 100)
	require.Len(t, results, 5, "expected rows from both pages")
	require.GreaterOrEqual(t, pages.Load(), int32(2), "page 2 was never requested")
}

// The limit caps the emitted rows even mid-page.
func TestQueryEnforcesLimit(t *testing.T) {
	server, _ := newBinaryedgeServer(t, 4, 4)
	session := newTestSession(t, server)

	results := collect(t, session, 3)
	require.Len(t, results, 3, "limit must cap emitted rows, got "+fmt.Sprint(len(results)))
}
