package publicwww

import (
	"context"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"
	"time"

	"github.com/projectdiscovery/uncover/sources"
	"github.com/stretchr/testify/require"
)

func collect(ch chan sources.Result) (hosts []string) {
	for r := range ch {
		if r.Error == nil {
			hosts = append(hosts, r.Host)
		}
	}
	return
}

func newSession(t *testing.T) *sources.Session {
	t.Helper()
	session, err := sources.NewSession(&sources.Keys{PublicwwwToken: "k"}, 0, 5, 0, []string{"publicwww"}, time.Second, "")
	require.NoError(t, err)
	return session
}

// the same export used to be requested again and again, emitting every row
// once per request until the count passed the limit
func TestQueryRequestsOnceAndHonorsLimit(t *testing.T) {
	var hits int32
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		atomic.AddInt32(&hits, 1)
		_, _ = w.Write([]byte("http://a.example.com;1\nhttp://b.example.com;2\nhttp://c.example.com;3\n"))
	}))
	t.Cleanup(ts.Close)
	orig := baseURL
	baseURL = ts.URL + "/"
	t.Cleanup(func() { baseURL = orig })

	ch, err := (&Agent{}).Query(context.Background(), newSession(t), &sources.Query{Query: "x", Limit: 100})
	require.NoError(t, err)
	require.Equal(t, []string{"a.example.com", "b.example.com", "c.example.com"}, collect(ch))
	require.EqualValues(t, 1, atomic.LoadInt32(&hits))

	ch, err = (&Agent{}).Query(context.Background(), newSession(t), &sources.Query{Query: "x", Limit: 2})
	require.NoError(t, err)
	require.Equal(t, []string{"a.example.com", "b.example.com"}, collect(ch))
}
