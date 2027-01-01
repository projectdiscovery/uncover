package nerdydata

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

func TestQueryStopsOnRepeatedNextPage(t *testing.T) {
	var calls atomic.Int32
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		n := calls.Add(1)
		w.Header().Set("Content-Type", "application/json")
		if n > 5 {
			_ = json.NewEncoder(w).Encode(Response{})
			return
		}
		_ = json.NewEncoder(w).Encode(Response{
			Sites: []Site{
				{Domain: "a.example.com", URL: "https://a.example.com"},
			},
			NextPage: "loop",
		})
	}))
	t.Cleanup(server.Close)

	original := baseURL
	baseURL = server.URL
	t.Cleanup(func() { baseURL = original })

	session, err := sources.NewSession(&sources.Keys{NerdyDataToken: "token"}, 0, 5, 60, []string{"nerdydata"}, time.Second, "")
	require.NoError(t, err)

	agent := &Agent{}
	ch, err := agent.Query(context.Background(), session, &sources.Query{Query: "test", Limit: 100})
	require.NoError(t, err)
	for range ch {
	}

	require.Equal(t, int32(2), calls.Load(), "pagination should stop once next_page repeats")
}

func TestQueryStopsOnCyclicNextPage(t *testing.T) {
	var calls atomic.Int32
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		n := calls.Add(1)
		w.Header().Set("Content-Type", "application/json")
		if n > 6 {
			_ = json.NewEncoder(w).Encode(Response{})
			return
		}
		next := "p1"
		switch r.URL.Query().Get("page") {
		case "p1":
			next = "p2"
		case "p2":
			next = "p1"
		}
		_ = json.NewEncoder(w).Encode(Response{
			Sites:    []Site{{Domain: "a.example.com", URL: "https://a.example.com"}},
			NextPage: next,
		})
	}))
	t.Cleanup(server.Close)

	original := baseURL
	baseURL = server.URL
	t.Cleanup(func() { baseURL = original })

	session, err := sources.NewSession(&sources.Keys{NerdyDataToken: "token"}, 0, 5, 60, []string{"nerdydata"}, time.Second, "")
	require.NoError(t, err)

	agent := &Agent{}
	ch, err := agent.Query(context.Background(), session, &sources.Query{Query: "test", Limit: 100})
	require.NoError(t, err)
	for range ch {
	}

	require.Equal(t, int32(3), calls.Load(), "pagination should stop on a multi-page cursor cycle")
}
