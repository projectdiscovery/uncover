package binaryedge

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

// eventRows builds events that each hold rowsPerEvent result rows, with
// ports numbered consecutively from 8000.
func eventRows(events, rowsPerEvent int) []BinaryedgeEvent {
	out := make([]BinaryedgeEvent, 0, events)
	port := 8000
	for i := 0; i < events; i++ {
		event := BinaryedgeEvent{Port: port}
		for j := 0; j < rowsPerEvent; j++ {
			event.Results = append(event.Results, BinaryedgeResult{
				Target: BinaryedgeTarget{IP: "1.2.3.4", Port: port, Protocol: "tcp"},
			})
			port++
		}
		out = append(out, event)
	}
	return out
}

func newBinaryedgeServer(t *testing.T, events, rowsPerEvent int) (*httptest.Server, *atomic.Int32) {
	t.Helper()
	var requests atomic.Int32
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		requests.Add(1)
		// the host endpoint is not paged
		if r.URL.RawQuery != "" {
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		resp := BinaryedgeResponse{Total: events, Query: "1.2.3.4", Events: eventRows(events, rowsPerEvent)}
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(resp)
	}))
	t.Cleanup(server.Close)
	return server, &requests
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

func ports(results []sources.Result) []int {
	out := make([]int, 0, len(results))
	for _, r := range results {
		out = append(out, r.Port)
	}
	return out
}

// Without a limit every row of every event is emitted from a single request.
func TestQueryEmitsAllRows(t *testing.T) {
	server, requests := newBinaryedgeServer(t, 2, 3)
	session := newTestSession(t, server)

	results := collect(t, session, 0)
	require.Equal(t, []int{8000, 8001, 8002, 8003, 8004, 8005}, ports(results))
	require.Equal(t, int32(1), requests.Load())
}

// The limit caps emitted rows, not events, even mid-event.
func TestQueryEnforcesLimit(t *testing.T) {
	server, _ := newBinaryedgeServer(t, 3, 2)
	session := newTestSession(t, server)

	results := collect(t, session, 3)
	require.Equal(t, []int{8000, 8001, 8002}, ports(results))
}

// A limit equal to the number of rows stops after one request.
func TestQueryLimitEqualsRows(t *testing.T) {
	server, requests := newBinaryedgeServer(t, 2, 2)
	session := newTestSession(t, server)

	results := collect(t, session, 4)
	require.Equal(t, []int{8000, 8001, 8002, 8003}, ports(results))
	require.Equal(t, int32(1), requests.Load())
}

// A non-200 response is reported as a single error result.
func TestQueryReportsStatusError(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusForbidden)
		_, _ = w.Write([]byte(`{"message":"forbidden"}`))
	}))
	t.Cleanup(server.Close)
	session := newTestSession(t, server)

	agent := &Agent{}
	ch, err := agent.Query(context.Background(), session, &sources.Query{Query: "1.2.3.4"})
	require.NoError(t, err)
	var results []sources.Result
	for res := range ch {
		results = append(results, res)
	}
	require.Len(t, results, 1)
	require.Error(t, results[0].Error)
}
