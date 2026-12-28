package hunter

import (
	"context"
	"fmt"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/projectdiscovery/uncover/sources"
	"github.com/stretchr/testify/require"
)

func TestQueryReportsAPIError(t *testing.T) {
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = fmt.Fprint(w, `{"code":401,"msg":"invalid api key","data":{"total":0,"arr":[]}}`)
	}))
	t.Cleanup(ts.Close)

	session, err := sources.NewSession(
		&sources.Keys{HunterToken: "token"}, 0, 5, 0, []string{"hunter"}, time.Second, "",
	)
	require.NoError(t, err)

	results := make(chan sources.Result, 4)
	resp := (&Agent{}).query(
		context.Background(),
		ts.URL+"?api-key=%s&search=%s&page=%d&page_size=%d&is_web=%d&start_time=%s&end_time=%s",
		session,
		&Request{ApiKey: "token", Search: "test", Page: 1, PageSize: 100},
		results,
	)
	require.Nil(t, resp)
	require.Len(t, results, 1)
	result := <-results
	require.Equal(t, "hunter", result.Source)
	require.EqualError(t, result.Error, "API error (code 401): invalid api key")
	require.Empty(t, result.IP)
}

func TestQueryStillReturnsResults(t *testing.T) {
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = fmt.Fprint(w, `{"code":200,"msg":"success","data":{"total":1,"arr":[{"ip":"1.1.1.1","port":80,"domain":"example.com"}]}}`)
	}))
	t.Cleanup(ts.Close)

	session, err := sources.NewSession(
		&sources.Keys{HunterToken: "token"}, 0, 5, 0, []string{"hunter"}, time.Second, "",
	)
	require.NoError(t, err)

	results := make(chan sources.Result, 4)
	resp := (&Agent{}).query(
		context.Background(),
		ts.URL+"?api-key=%s&search=%s&page=%d&page_size=%d&is_web=%d&start_time=%s&end_time=%s",
		session,
		&Request{ApiKey: "token", Search: "test", Page: 1, PageSize: 100},
		results,
	)
	require.NotNil(t, resp)
	require.Len(t, results, 1)
	result := <-results
	require.NoError(t, result.Error)
	require.Equal(t, "1.1.1.1", result.IP)
	require.Equal(t, 80, result.Port)
	require.Equal(t, "example.com", result.Host)
}
