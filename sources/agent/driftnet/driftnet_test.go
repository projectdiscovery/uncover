package driftnet

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"sync"
	"sync/atomic"
	"testing"

	"github.com/projectdiscovery/ratelimit"
	"github.com/projectdiscovery/retryablehttp-go"
	"github.com/projectdiscovery/uncover/sources"
	"github.com/stretchr/testify/require"
)

type bodyTracker struct {
	base     http.RoundTripper
	requests atomic.Int64
	open     atomic.Int64
	maxOpen  atomic.Int64
	closed   atomic.Int64
}

func (bt *bodyTracker) RoundTrip(req *http.Request) (*http.Response, error) {
	resp, err := bt.base.RoundTrip(req)
	if err != nil {
		return nil, err
	}
	bt.requests.Add(1)
	if resp.Body != nil {
		cur := bt.open.Add(1)
		for {
			prev := bt.maxOpen.Load()
			if cur <= prev || bt.maxOpen.CompareAndSwap(prev, cur) {
				break
			}
		}
		resp.Body = &trackingReadCloser{
			ReadCloser: resp.Body,
			tracker:    bt,
		}
	}
	return resp, nil
}

type trackingReadCloser struct {
	io.ReadCloser
	tracker *bodyTracker
	once    sync.Once
}

func (t *trackingReadCloser) Close() error {
	var err error
	t.once.Do(func() {
		err = t.ReadCloser.Close()
		t.tracker.open.Add(-1)
		t.tracker.closed.Add(1)
	})
	return err
}

func newTestSession(t *testing.T, rt http.RoundTripper) *sources.Session {
	t.Helper()
	limiter, err := ratelimit.NewMultiLimiter(context.Background(), &ratelimit.Options{
		IsUnlimited: true,
		Key:         "driftnet",
	})
	require.NoError(t, err)
	httpClient := &http.Client{Transport: rt}
	return &sources.Session{
		Keys: &sources.Keys{
			DriftnetToken: "test-token",
		},
		Client:     retryablehttp.NewWithHTTPClient(httpClient, retryablehttp.Options{RetryMax: 0}),
		RateLimits: limiter,
	}
}

func restoreURLs(t *testing.T) {
	t.Helper()
	origProto := protocolURL
	origDomains := domainsURL
	origIPPorts := openPortIPPortsURL
	t.Cleanup(func() {
		protocolURL = origProto
		domainsURL = origDomains
		openPortIPPortsURL = origIPPorts
	})
}

func makePaginatedItem(ip, port, host string) DriftnetAPIResult {
	return DriftnetAPIResult{
		Items: []DriftnetAPIResultItem{
			{Type: "ip", Value: ip},
			{Type: "port-tcp", Value: port},
			{Type: "host", Value: host},
		},
	}
}

func TestQuerySearchTermClosesBodyPerPage(t *testing.T) {
	restoreURLs(t)

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		var payload DriftnetAPIPaginatedResponse
		switch r.URL.Path {
		case "/protocols":
			if r.URL.Query().Get("page") == "" {
				payload.Results = make([]DriftnetAPIResult, 100)
				for i := range payload.Results {
					payload.Results[i] = makePaginatedItem("192.0.2.1", "443", "a.example")
				}
			} else {
				payload.Results = []DriftnetAPIResult{
					makePaginatedItem("192.0.2.2", "443", "b.example"),
				}
			}
		case "/domains":
			payload.Results = []DriftnetAPIResult{
				makePaginatedItem("192.0.2.3", "80", "c.example"),
			}
		default:
			http.NotFound(w, r)
			return
		}
		require.NoError(t, json.NewEncoder(w).Encode(payload))
	}))
	t.Cleanup(srv.Close)

	protocolURL = srv.URL + "/protocols?from=%s&most_recent=true&%s"
	domainsURL = srv.URL + "/domains?from=%s&most_recent=true&%s"

	tracker := &bodyTracker{base: srv.Client().Transport}
	session := newTestSession(t, tracker)

	ch, err := (&Agent{}).Query(context.Background(), session, &sources.Query{
		Query: "example",
		Limit: 200,
	})
	require.NoError(t, err)

	var count int
	for res := range ch {
		require.NoError(t, res.Error)
		count++
	}

	require.Equal(t, 102, count)
	require.Equal(t, int64(3), tracker.requests.Load())
	require.Equal(t, int64(3), tracker.closed.Load())
	require.Equal(t, int64(0), tracker.open.Load())
	require.Equal(t, int64(1), tracker.maxOpen.Load())
}

func TestQueryIPCIDRClosesBodyPerCIDR(t *testing.T) {
	restoreURLs(t)

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		require.Equal(t, "/ipports", r.URL.Path)
		payload := DriftnetAPIOpenIPPortResponse{
			Values: DriftnetAPIIPSummary{
				"192.0.2.1": {
					Values: DriftnetAPIPortCount{443: 1},
				},
			},
		}
		require.NoError(t, json.NewEncoder(w).Encode(payload))
	}))
	t.Cleanup(srv.Close)

	openPortIPPortsURL = srv.URL + "/ipports?from=%s&ip=%s"

	tracker := &bodyTracker{base: srv.Client().Transport}
	session := newTestSession(t, tracker)

	ch, err := (&Agent{}).Query(context.Background(), session, &sources.Query{
		Query: "192.0.2.0/21",
		Limit: 100,
	})
	require.NoError(t, err)

	var count int
	for res := range ch {
		require.NoError(t, res.Error)
		count++
	}

	require.Equal(t, 2, count)
	require.Equal(t, int64(2), tracker.requests.Load())
	require.Equal(t, int64(2), tracker.closed.Load())
	require.Equal(t, int64(0), tracker.open.Load())
	require.Equal(t, int64(1), tracker.maxOpen.Load())
}

func TestQuerySearchTermClosesBodyOnDecodeError(t *testing.T) {
	restoreURLs(t)

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte("{bad"))
	}))
	t.Cleanup(srv.Close)

	protocolURL = srv.URL + "/protocols?from=%s&most_recent=true&%s"
	domainsURL = srv.URL + "/domains?from=%s&most_recent=true&%s"

	tracker := &bodyTracker{base: srv.Client().Transport}
	session := newTestSession(t, tracker)

	ch, err := (&Agent{}).Query(context.Background(), session, &sources.Query{
		Query: "example",
		Limit: 10,
	})
	require.NoError(t, err)

	var errCount int
	for res := range ch {
		if res.Error != nil {
			errCount++
		}
	}

	require.Equal(t, 1, errCount)
	require.Equal(t, int64(1), tracker.requests.Load())
	require.Equal(t, int64(1), tracker.closed.Load())
	require.Equal(t, int64(0), tracker.open.Load())
}

func TestQuerySearchTermHandlesNoContent(t *testing.T) {
	restoreURLs(t)

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/protocols":
			w.WriteHeader(http.StatusNoContent)
		case "/domains":
			w.Header().Set("Content-Type", "application/json")
			payload := DriftnetAPIPaginatedResponse{
				Results: []DriftnetAPIResult{
					makePaginatedItem("192.0.2.3", "80", "c.example"),
				},
			}
			require.NoError(t, json.NewEncoder(w).Encode(payload))
		default:
			http.NotFound(w, r)
		}
	}))
	t.Cleanup(srv.Close)

	protocolURL = srv.URL + "/protocols?from=%s&most_recent=true&%s"
	domainsURL = srv.URL + "/domains?from=%s&most_recent=true&%s"

	tracker := &bodyTracker{base: srv.Client().Transport}
	session := newTestSession(t, tracker)

	ch, err := (&Agent{}).Query(context.Background(), session, &sources.Query{
		Query: "example",
		Limit: 10,
	})
	require.NoError(t, err)

	var count int
	for res := range ch {
		require.NoError(t, res.Error)
		count++
	}

	require.Equal(t, 1, count)
	require.Equal(t, int64(2), tracker.requests.Load())
	require.Equal(t, int64(2), tracker.closed.Load())
	require.Equal(t, int64(0), tracker.open.Load())
	require.Equal(t, int64(1), tracker.maxOpen.Load())
}

func TestQueryIPCIDRHandlesNoContent(t *testing.T) {
	restoreURLs(t)

	var hits atomic.Int64
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		require.Equal(t, "/ipports", r.URL.Path)
		if hits.Add(1) == 1 {
			w.WriteHeader(http.StatusNoContent)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		payload := DriftnetAPIOpenIPPortResponse{
			Values: DriftnetAPIIPSummary{
				"192.0.2.1": {
					Values: DriftnetAPIPortCount{443: 1},
				},
			},
		}
		require.NoError(t, json.NewEncoder(w).Encode(payload))
	}))
	t.Cleanup(srv.Close)

	openPortIPPortsURL = srv.URL + "/ipports?from=%s&ip=%s"

	tracker := &bodyTracker{base: srv.Client().Transport}
	session := newTestSession(t, tracker)

	ch, err := (&Agent{}).Query(context.Background(), session, &sources.Query{
		Query: "192.0.2.0/21",
		Limit: 100,
	})
	require.NoError(t, err)

	var count int
	for res := range ch {
		require.NoError(t, res.Error)
		count++
	}

	require.Equal(t, 1, count)
	require.Equal(t, int64(2), tracker.requests.Load())
	require.Equal(t, int64(2), tracker.closed.Load())
	require.Equal(t, int64(0), tracker.open.Load())
	require.Equal(t, int64(1), tracker.maxOpen.Load())
}
