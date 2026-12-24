package shodanidb

import (
	"context"
	"errors"
	"io"
	"net/http"
	"runtime"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/projectdiscovery/uncover/sources"
	"github.com/stretchr/testify/require"
)

// Stopping at the limit must not leave the address producer blocked on a
// channel that no one reads.
func TestQueryAtLimitLeavesNoProducerGoroutine(t *testing.T) {
	session, err := sources.NewSession(&sources.Keys{}, 0, 5, 0, []string{"shodan-idb"}, time.Second, "")
	require.NoError(t, err)
	tr := &countingTransport{}
	session.Client.HTTPClient.Transport = tr

	ch, err := (&Agent{}).Query(context.Background(), session, &sources.Query{Query: "10.0.0.0/28", Limit: 2})
	require.NoError(t, err)
	for range ch {
	}
	require.EqualValues(t, 2, atomic.LoadInt32(&tr.opened))

	buf := make([]byte, 1<<20)
	n := runtime.Stack(buf, true)
	require.NotContains(t, string(buf[:n]), "mapcidr.IpAddresses",
		"address producer goroutine still blocked after the limit was reached")
}

type failingTransport struct {
	requests int32
	garbage  bool
}

func (f *failingTransport) RoundTrip(r *http.Request) (*http.Response, error) {
	atomic.AddInt32(&f.requests, 1)
	if !f.garbage {
		return nil, errors.New("connection refused")
	}
	return &http.Response{StatusCode: http.StatusOK, Header: http.Header{}, Body: io.NopCloser(strings.NewReader("not json")), Request: r}, nil
}

// An error on an address must not skip the end of the range: every address is
// requested exactly once, the last one included.
func TestQueryWhenEveryRequestFailsStopsAtTheEndOfTheRange(t *testing.T) {
	for _, garbage := range []bool{false, true} {
		for query, want := range map[string]int32{"192.0.2.0/30": 4, "192.0.2.1": 1} {
			session, err := sources.NewSession(&sources.Keys{}, 0, 5, 0, []string{"shodan-idb"}, time.Second, "")
			require.NoError(t, err)
			tr := &failingTransport{garbage: garbage}
			session.Client.HTTPClient.Transport = tr

			ch, err := (&Agent{}).Query(context.Background(), session, &sources.Query{Query: query})
			require.NoError(t, err)
			errs := 0
			for result := range ch {
				require.Error(t, result.Error)
				errs++
			}
			require.EqualValues(t, want, errs, "query %s garbage %v", query, garbage)
			require.EqualValues(t, want, atomic.LoadInt32(&tr.requests), "query %s garbage %v", query, garbage)
		}
	}
}

// An IPv4-mapped range passes the query guard and holds IPv4 addresses.
func TestQueryWalksAnIPv4MappedRange(t *testing.T) {
	session, err := sources.NewSession(&sources.Keys{}, 0, 5, 0, []string{"shodan-idb"}, time.Second, "")
	require.NoError(t, err)
	tr := &failingTransport{}
	session.Client.HTTPClient.Transport = tr

	ch, err := (&Agent{}).Query(context.Background(), session, &sources.Query{Query: "::ffff:192.0.2.0/126"})
	require.NoError(t, err)
	for range ch {
	}
	require.EqualValues(t, 4, atomic.LoadInt32(&tr.requests))
}
