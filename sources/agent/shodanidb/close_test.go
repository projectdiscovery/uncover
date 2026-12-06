package shodanidb

import (
	"context"
	"io"
	"net/http"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/projectdiscovery/uncover/sources"
	"github.com/stretchr/testify/require"
)

type closeCounter struct {
	io.Reader
	n *int32
}

func (c closeCounter) Close() error { atomic.AddInt32(c.n, 1); return nil }

type countingTransport struct{ opened, closed int32 }

func (c *countingTransport) RoundTrip(r *http.Request) (*http.Response, error) {
	atomic.AddInt32(&c.opened, 1)
	return &http.Response{
		StatusCode: http.StatusOK,
		Status:     "200 OK",
		Header:     http.Header{},
		Body:       closeCounter{Reader: strings.NewReader(`{"ip":"10.0.0.1","ports":[80],"hostnames":[]}`), n: &c.closed},
		Request:    r,
	}, nil
}

// every per-address response must be closed, not only the last one
func TestQueryClosesEveryResponseBody(t *testing.T) {
	session, err := sources.NewSession(&sources.Keys{}, 0, 5, 0, []string{"shodan-idb"}, time.Second, "")
	require.NoError(t, err)
	tr := &countingTransport{}
	session.Client.HTTPClient.Transport = tr

	ch, err := (&Agent{}).Query(context.Background(), session, &sources.Query{Query: "10.0.0.0/31", Limit: 100})
	require.NoError(t, err)
	for range ch {
	}
	require.EqualValues(t, 2, atomic.LoadInt32(&tr.opened))
	require.EqualValues(t, atomic.LoadInt32(&tr.opened), atomic.LoadInt32(&tr.closed))
}
