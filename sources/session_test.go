package sources

import (
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/julienschmidt/httprouter"
	"github.com/projectdiscovery/retryablehttp-go"
	"github.com/stretchr/testify/require"
)

func TestSessionRetry(t *testing.T) {
	router := httprouter.New()
	router.GET("/", httprouter.Handle(func(w http.ResponseWriter, r *http.Request, _ httprouter.Params) {
		time.Sleep(10 * time.Second)
		t.Log("Slept for 10 seconds")
	}))
	ts := httptest.NewServer(router)
	engines := []string{"shodan", "publicwww"}
	session, err := NewSession(&Keys{}, 5, 3, 60, engines, time.Second, "")
	require.Nil(t, err)
	req, err := retryablehttp.NewRequest(http.MethodGet, ts.URL, nil)
	require.Nil(t, err)
	resp, err := session.Do(req, engines[0])
	t.Log(resp, err)
	require.ErrorContains(t, err, "giving up after 6 attempts")
	require.Nil(t, resp)
}

// A non-200 response must not leak API keys carried in the query string
// (shodan, fofa, hunter and google all authenticate that way).
func TestSessionErrorRedactsCredentialParams(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusUnauthorized)
	}))
	defer server.Close()

	session, err := NewSession(&Keys{}, 0, 5, 0, []string{"shodan"}, time.Second, "")
	require.NoError(t, err)

	request, err := retryablehttp.NewRequest(http.MethodGet,
		server.URL+"/search?key=SECRET-TOKEN&query=visible-term&api-key=ANOTHER-SECRET", nil)
	require.NoError(t, err)

	_, err = session.Do(request, "shodan")
	require.Error(t, err)
	require.NotContains(t, err.Error(), "SECRET-TOKEN", "api key leaked into error output")
	require.NotContains(t, err.Error(), "ANOTHER-SECRET", "api key leaked into error output")
	require.Contains(t, err.Error(), "visible-term", "non-credential query params should stay for debugging")
	require.Contains(t, err.Error(), "401")
}
