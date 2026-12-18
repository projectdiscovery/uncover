package hunterhow

import (
	"context"
	"encoding/base64"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/projectdiscovery/uncover/sources"
	"github.com/stretchr/testify/require"
)

func TestQueryStopsAtLimit(t *testing.T) {
	var pages int32
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		atomic.AddInt32(&pages, 1)
		var rows []string
		for i := 0; i < 5; i++ {
			rows = append(rows, fmt.Sprintf(`{"domain":"h%d.example.com","ip":"1.1.1.%d","port":80}`, i, i))
		}
		_, _ = fmt.Fprintf(w, `{"code":200,"message":"ok","data":{"list":[%s]}}`, strings.Join(rows, ","))
	}))
	t.Cleanup(ts.Close)
	orig := baseURL
	baseURL = ts.URL + "/"
	t.Cleanup(func() { baseURL = orig })

	session, err := sources.NewSession(&sources.Keys{HunterHowToken: "k"}, 0, 5, 0, []string{"hunterhow"}, time.Second, "")
	require.NoError(t, err)
	ch, err := (&Agent{}).Query(context.Background(), session, &sources.Query{Query: "x", Limit: 7})
	require.NoError(t, err)
	n := 0
	for r := range ch {
		if r.Error == nil {
			n++
		}
	}
	// 5 from the first page, 2 from the second, and no third request
	require.Equal(t, 7, n)
	require.EqualValues(t, 2, atomic.LoadInt32(&pages))
}

// With no limit every page is read, and the loop still ends on the first
// empty page instead of spinning.
func TestQueryWithoutLimitStopsOnEmptyPage(t *testing.T) {
	var pages int32
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		n := atomic.AddInt32(&pages, 1)
		if n > 20 {
			http.Error(w, "runaway loop", http.StatusInternalServerError)
			return
		}
		if n > 3 {
			_, _ = fmt.Fprint(w, `{"code":200,"message":"ok","data":{"list":[]}}`)
			return
		}
		_, _ = fmt.Fprintf(w, `{"code":200,"message":"ok","data":{"list":[{"domain":"h%d.example.com","ip":"1.1.1.1","port":80},{"domain":"i%d.example.com","ip":"1.1.1.2","port":80}]}}`, n, n)
	}))
	t.Cleanup(ts.Close)
	orig := baseURL
	baseURL = ts.URL + "/"
	t.Cleanup(func() { baseURL = orig })

	session, err := sources.NewSession(&sources.Keys{HunterHowToken: "k"}, 0, 5, 0, []string{"hunterhow"}, time.Second, "")
	require.NoError(t, err)
	ch, err := (&Agent{}).Query(context.Background(), session, &sources.Query{Query: "x", Limit: 0})
	require.NoError(t, err)
	n := 0
	for r := range ch {
		if r.Error == nil {
			n++
		}
	}
	require.Equal(t, 6, n)
	require.EqualValues(t, 4, atomic.LoadInt32(&pages))
}

func TestBuildURLQueryEscapesBase64(t *testing.T) {
	// Contains bytes whose base64.StdEncoding output includes '+', '/', and '='.
	rawQuery := `body=">>>" && title=">>?"`
	expectedB64 := base64.StdEncoding.EncodeToString([]byte(rawQuery))
	require.Contains(t, expectedB64, "+")

	req := &Request{Query: rawQuery, Page: 1, PageSize: 10}
	parsed, err := url.Parse(req.buildURL("test-key"))
	require.NoError(t, err)

	gotQuery := parsed.Query().Get("query")
	require.Equal(t, expectedB64, gotQuery)
	decoded, err := base64.StdEncoding.DecodeString(gotQuery)
	require.NoError(t, err)
	require.Equal(t, rawQuery, string(decoded))
}
