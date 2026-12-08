package netlas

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
}

func (p *pagesTransport) RoundTrip(req *http.Request) (*http.Response, error) {
	p.requests.Add(1)
	items := make([]string, p.perPage)
	for i := range items {
		items[i] = fmt.Sprintf(`{"data":{"ip":"10.0.0.%d","port":80}}`, i)
	}
	body := fmt.Sprintf(`{"items":[%s]}`, strings.Join(items, ","))
	return &http.Response{
		StatusCode: http.StatusOK,
		Header:     http.Header{"Content-Type": []string{"application/json"}},
		Body:       io.NopCloser(strings.NewReader(body)),
		Request:    req,
	}, nil
}

func TestQueryStopsAtLimit(t *testing.T) {
	session, err := sources.NewSession(&sources.Keys{NetlasToken: "key"}, 0, 5, 0, []string{"netlas"}, time.Second, "")
	require.NoError(t, err)
	transport := &pagesTransport{perPage: 20}
	session.Client.HTTPClient.Transport = transport

	ch, err := (&Agent{}).Query(context.Background(), session, &sources.Query{Query: "port:80", Limit: 100})
	require.NoError(t, err)

	count := 0
	for result := range ch {
		require.NoError(t, result.Error)
		count++
	}
	require.Equal(t, 100, count)
	require.EqualValues(t, 5, transport.requests.Load())
}

func TestQueryHonorsLimitWithinPage(t *testing.T) {
	session, err := sources.NewSession(&sources.Keys{NetlasToken: "key"}, 0, 5, 0, []string{"netlas"}, time.Second, "")
	require.NoError(t, err)
	session.Client.HTTPClient.Transport = &pagesTransport{perPage: 20}

	ch, err := (&Agent{}).Query(context.Background(), session, &sources.Query{Query: "port:80", Limit: 7})
	require.NoError(t, err)

	count := 0
	for result := range ch {
		require.NoError(t, result.Error)
		count++
	}
	require.Equal(t, 7, count)
}
