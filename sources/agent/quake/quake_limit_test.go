package quake

import (
	"context"
	"fmt"
	"io"
	"net/http"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/projectdiscovery/uncover/sources"
	"github.com/stretchr/testify/require"
)

type pagesTransport struct {
	requests atomic.Int64
	perPage  int
	total    int
}

func (p *pagesTransport) RoundTrip(req *http.Request) (*http.Response, error) {
	p.requests.Add(1)
	items := make([]string, p.perPage)
	for i := range items {
		items[i] = fmt.Sprintf(`{"ip":"10.0.0.%d","port":80,"hostname":""}`, i)
	}
	body := fmt.Sprintf(`{"data":[%s],"meta":{"pagination":{"count":%d,"total":%d}}}`, strings.Join(items, ","), p.perPage, p.total)
	return &http.Response{
		StatusCode: http.StatusOK,
		Header:     http.Header{"Content-Type": []string{"application/json"}},
		Body:       io.NopCloser(strings.NewReader(body)),
		Request:    req,
	}, nil
}

func TestQueryStopsAtLimit(t *testing.T) {
	session, err := sources.NewSession(&sources.Keys{QuakeToken: "key"}, 0, 5, 0, []string{"quake"}, time.Second, "")
	require.NoError(t, err)
	transport := &pagesTransport{perPage: 100, total: 10000}
	session.Client.HTTPClient.Transport = transport

	ch, err := (&Agent{}).Query(context.Background(), session, &sources.Query{Query: "port:80", Limit: 100})
	require.NoError(t, err)

	count := 0
	for result := range ch {
		require.NoError(t, result.Error)
		count++
	}
	require.Equal(t, 100, count)
	require.EqualValues(t, 1, transport.requests.Load())
}

func TestQueryHonorsLimitWithinPage(t *testing.T) {
	session, err := sources.NewSession(&sources.Keys{QuakeToken: "key"}, 0, 5, 0, []string{"quake"}, time.Second, "")
	require.NoError(t, err)
	session.Client.HTTPClient.Transport = &pagesTransport{perPage: 100, total: 10000}

	ch, err := (&Agent{}).Query(context.Background(), session, &sources.Query{Query: "port:80", Limit: 7})
	require.NoError(t, err)

	count := 0
	for result := range ch {
		require.NoError(t, result.Error)
		count++
	}
	require.Equal(t, 7, count)
}
