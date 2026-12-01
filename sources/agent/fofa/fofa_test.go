package fofa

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
