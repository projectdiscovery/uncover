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

// Rows from the FOFA API are indexed as [0], [1], [2] with no length check,
// so a short row panics and crashes the process.
func TestFofaShortRowDoesNotPanic(t *testing.T) {
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = fmt.Fprint(w, `{"error":false,"size":1,"results":[["1.1.1.1","443","example.com"],["2.2.2.2"],[]]}`)
	}))
	defer ts.Close()

	session, err := sources.NewSession(&sources.Keys{FofaKey: "k"}, 1, 5, 0, []string{"fofa"}, time.Second, "")
	require.Nil(t, err)

	results := make(chan sources.Result, 10)
	agent := &Agent{}
	agent.query(context.Background(), ts.URL+"/?key=%s&qbase64=%s&fields=%s&page=%d&size=%d&full=%v", session, &FofaRequest{Query: "test"}, results, 0)
	close(results)

	var got []sources.Result
	for r := range results {
		got = append(got, r)
	}
	require.Equal(t, 1, len(got), "only the complete row should be emitted, got: %v", got)
	require.Equal(t, "1.1.1.1", got[0].IP)
}
