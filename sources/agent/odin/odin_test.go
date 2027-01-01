package odin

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

// The limit applies to emitted results, not to hosts: one host can carry
// many services, so counting hosts over-reports beyond the requested limit.
func TestQueryLimitCountsEmittedResults(t *testing.T) {
	host := func(ip string, ports ...int) HostData {
		h := HostData{IP: ip}
		for _, p := range ports {
			h.Services = append(h.Services, Service{Port: p, Protocol: "tcp"})
		}
		return h
	}
	page := OdinResponse{
		Success: true,
		Pagination: Pagination{
			Last:  []float64{1, 2},
			Total: 100,
		},
		Data: []HostData{
			host("1.1.1.1", 22, 80, 443, 8080, 8443),
			host("2.2.2.2", 22, 80, 443, 8080, 8443),
		},
	}

	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		var req OdinRequest
		_ = json.NewDecoder(r.Body).Decode(&req)
		if len(req.Start) == 2 {
			// second page: nothing left
			_ = json.NewEncoder(w).Encode(OdinResponse{Success: true})
			return
		}
		_ = json.NewEncoder(w).Encode(page)
	}))
	t.Cleanup(ts.Close)

	originalURL := OdinAPIURL
	OdinAPIURL = ts.URL
	t.Cleanup(func() { OdinAPIURL = originalURL })

	session, err := sources.NewSession(&sources.Keys{OdinToken: "test"}, 0, 5, 60, []string{"odin"}, time.Second, "")
	require.NoError(t, err)

	agent := &Agent{}
	ch, err := agent.Query(context.Background(), session, &sources.Query{Query: "services:exists", Limit: 4})
	require.NoError(t, err)

	var results []sources.Result
	for res := range ch {
		require.NoError(t, res.Error)
		results = append(results, res)
	}
	require.Len(t, results, 4, "limit must cap emitted results, not hosts")
}

func TestQueryStopsOnStalledPaginationCursor(t *testing.T) {
	cases := []struct {
		name     string
		last     []float64
		wantReqs int
	}{
		{name: "missing cursor", last: nil, wantReqs: 1},
		{name: "incomplete cursor", last: []float64{1}, wantReqs: 1},
		{name: "repeated cursor", last: []float64{1, 2}, wantReqs: 2},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			reqs := 0
			ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				reqs++
				if reqs > 5 {
					t.Errorf("pagination did not stop after stalled cursor (%d requests)", reqs)
					_ = json.NewEncoder(w).Encode(OdinResponse{Success: true})
					return
				}
				w.Header().Set("Content-Type", "application/json")
				_ = json.NewEncoder(w).Encode(OdinResponse{
					Success:    true,
					Pagination: Pagination{Last: tc.last, Total: 100},
					Data: []HostData{
						{IP: "1.1.1.1", Services: []Service{{Port: 443, Protocol: "tcp"}}},
					},
				})
			}))
			t.Cleanup(ts.Close)

			origURL := OdinAPIURL
			OdinAPIURL = ts.URL
			t.Cleanup(func() { OdinAPIURL = origURL })

			session, err := sources.NewSession(&sources.Keys{OdinToken: "test"}, 0, 5, 60, []string{"odin"}, time.Second, "")
			require.NoError(t, err)

			ch, err := (&Agent{}).Query(context.Background(), session, &sources.Query{Query: "services:exists", Limit: 10})
			require.NoError(t, err)
			for res := range ch {
				require.NoError(t, res.Error)
			}
			require.Equal(t, tc.wantReqs, reqs)
		})
	}
}
