package shodan

import (
	"context"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/projectdiscovery/uncover/sources"
	"github.com/stretchr/testify/require"
)

// A match whose port or address is null, or of a type the agent does not
// expect, is still reported instead of panicking the whole scan.
func TestQuerySkipsMatchFieldsOfAnUnexpectedType(t *testing.T) {
	body := `{
		"total": 3,
		"matches": [
			{"port": null, "ip_str": null, "hostnames": ["null-fields.example"]},
			{"port": "8080", "ip_str": 12345, "hostnames": "not-a-list"},
			{"port": 443, "ip_str": "192.0.2.1", "hostnames": ["ok.example"]}
		]
	}`
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(body))
	}))
	defer srv.Close()

	original := URL
	URL = srv.URL + "/?key=%s&query=%s&page=%d"
	defer func() { URL = original }()

	session, err := sources.NewSession(&sources.Keys{Shodan: "key"}, 0, 5, 60, []string{"shodan"}, time.Second, "")
	require.NoError(t, err)

	results := make(chan sources.Result, 8)
	agent := &Agent{}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	response := agent.query(ctx, URL, session, &ShodanRequest{Query: "test", Page: 1}, results, 0)
	require.NotNil(t, response)
	close(results)

	var got []sources.Result
	for result := range results {
		require.NoError(t, result.Error)
		got = append(got, result)
	}
	require.Len(t, got, 3, "every match is reported, including the ones with unusable fields")
	require.Equal(t, 0, got[0].Port, "a null port names no port")
	require.Empty(t, got[0].IP, "a null address names no address")
	require.Equal(t, 0, got[1].Port, "a port sent as a string is not a port")
	require.Empty(t, got[1].IP, "an address sent as a number is not an address")
	require.Equal(t, 443, got[2].Port)
	require.Equal(t, "192.0.2.1", got[2].IP)
	require.Equal(t, "ok.example", got[2].Host)
}
