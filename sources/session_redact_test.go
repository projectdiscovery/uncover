package sources

import (
	"net/http"
	"net/http/httptest"
	"net/url"
	"testing"
	"time"

	"github.com/projectdiscovery/retryablehttp-go"
	"github.com/stretchr/testify/require"
)

// A transport failure after a redirect names the URL it failed on. That URL
// can carry a credential the request we built did not, so the error must be
// masked before it reaches a log or an issue report.
func TestSessionDoRedactsACredentialInAFailedRedirectedRequest(t *testing.T) {
	dead := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {}))
	target := dead.URL + "/next?key=ab%2Bcd"
	dead.Close()

	origin := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, target, http.StatusFound)
	}))
	t.Cleanup(origin.Close)

	session, err := NewSession(&Keys{}, 0, 5, 0, []string{"quake"}, time.Second, "")
	require.NoError(t, err)
	request, err := retryablehttp.NewRequest(http.MethodGet, origin.URL+"/search?key=ab%2Bcd", nil)
	require.NoError(t, err)

	_, err = session.Do(request, "quake")
	require.Error(t, err)
	require.NotContains(t, err.Error(), "ab%2Bcd", "the encoded credential must not be printed")
	require.NotContains(t, err.Error(), "ab+cd", "nor the decoded one")
	require.Contains(t, err.Error(), "xxxxx", "the parameter is masked, not dropped")
	var urlErr *url.Error
	require.ErrorAs(t, err, &urlErr, "the cause stays reachable through Unwrap")
}

// A request that failed on the URL we built is masked too.
func TestSessionDoRedactsACredentialOnTheFirstRequest(t *testing.T) {
	dead := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {}))
	raw := dead.URL + "/search?api_key=plainsecret"
	dead.Close()

	session, err := NewSession(&Keys{}, 0, 5, 0, []string{"quake"}, time.Second, "")
	require.NoError(t, err)
	request, err := retryablehttp.NewRequest(http.MethodGet, raw, nil)
	require.NoError(t, err)

	_, err = session.Do(request, "quake")
	require.Error(t, err)
	require.NotContains(t, err.Error(), "plainsecret")
	require.Contains(t, err.Error(), "xxxxx")
}
