package fofa

import (
	"context"
	"encoding/base64"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/projectdiscovery/uncover/sources"
	"github.com/stretchr/testify/require"
)

func TestFofaQueryShortRow(t *testing.T) {
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = fmt.Fprint(w, `{"error":false,"size":2,"results":[["1.1.1.1","80"],["2.2.2.2","443","example.com"]]}`)
	}))
	defer ts.Close()

	originalURL := URL
	URL = ts.URL + "?key=%s&qbase64=%s&fields=%s&page=%d&size=%d&full=%t"
	defer func() { URL = originalURL }()

	keys := &sources.Keys{FofaEmail: "user@example.com", FofaKey: "test-fofa-key"}
	session, err := sources.NewSession(keys, 1, 5, 0, []string{"fofa"}, time.Second, "")
	require.NoError(t, err)

	agent := &Agent{}
	ch, err := agent.Query(context.Background(), session, &sources.Query{Query: "test", Limit: 2})
	require.NoError(t, err)

	var good, bad int
	for r := range ch {
		if r.Error != nil {
			bad++
			continue
		}
		require.Equal(t, "example.com", r.Host)
		good++
	}
	require.Equal(t, 1, good, "the complete row should be returned")
	require.Equal(t, 1, bad, "the short row should be reported as an error instead of panicking")
}

func TestQueryHonorsLimitWithinPage(t *testing.T) {
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		var rows []string
		for i := 0; i < 20; i++ {
			rows = append(rows, fmt.Sprintf(`["1.1.1.%d","80","h%d"]`, i, i))
		}
		_, _ = fmt.Fprintf(w, `{"error":false,"size":1000,"results":[%s]}`, strings.Join(rows, ","))
	}))
	t.Cleanup(ts.Close)

	originalURL := URL
	URL = ts.URL + "/?key=%s&qbase64=%s&fields=%s&page=%d&size=%d&full=%t"
	t.Cleanup(func() { URL = originalURL })

	session, err := sources.NewSession(&sources.Keys{FofaEmail: "a@b.c", FofaKey: "k"}, 0, 5, 60, []string{"fofa"}, time.Second, "")
	require.NoError(t, err)
	ch, err := (&Agent{}).Query(context.Background(), session, &sources.Query{Query: "x", Limit: 7})
	require.NoError(t, err)
	n := 0
	for r := range ch {
		if r.Error == nil {
			n++
		}
	}
	require.Equal(t, 7, n)
}

func TestQueryURLEscapesBase64(t *testing.T) {
	// Contains bytes whose base64.StdEncoding output includes '+', '/', and '='.
	rawQuery := `body=">>>" && title=">>?"`
	expectedB64 := base64.StdEncoding.EncodeToString([]byte(rawQuery))
	require.Contains(t, expectedB64, "+")

	gotQBase64 := make(chan string, 1)
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotQBase64 <- r.URL.Query().Get("qbase64")
		w.Header().Set("Content-Type", "application/json")
		_, _ = fmt.Fprint(w, `{"error":false,"size":0,"results":[]}`)
	}))
	t.Cleanup(ts.Close)

	originalURL := URL
	URL = ts.URL + "/?key=%s&qbase64=%s&fields=%s&page=%d&size=%d&full=%t"
	t.Cleanup(func() { URL = originalURL })

	session, err := sources.NewSession(&sources.Keys{FofaEmail: "a@b.c", FofaKey: "k"}, 0, 5, 60, []string{"fofa"}, time.Second, "")
	require.NoError(t, err)
	ch, err := (&Agent{}).Query(context.Background(), session, &sources.Query{Query: rawQuery, Limit: 1})
	require.NoError(t, err)
	for range ch {
	}

	got := <-gotQBase64
	require.Equal(t, expectedB64, got)
	decoded, err := base64.StdEncoding.DecodeString(got)
	require.NoError(t, err)
	require.Equal(t, rawQuery, string(decoded))
}
