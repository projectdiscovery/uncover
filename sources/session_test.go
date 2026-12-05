package sources

import (
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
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

type trackedBody struct {
	io.Reader
	closed *int32
}

func (b trackedBody) Close() error {
	atomic.AddInt32(b.closed, 1)
	return nil
}

type trackingTransport struct {
	status int
	opened int32
	closed int32
}

func (t *trackingTransport) RoundTrip(r *http.Request) (*http.Response, error) {
	atomic.AddInt32(&t.opened, 1)
	return &http.Response{
		StatusCode: t.status,
		Status:     http.StatusText(t.status),
		Header:     http.Header{},
		Body:       trackedBody{Reader: strings.NewReader(`{"error":"nope"}`), closed: &t.closed},
		Request:    r,
	}, nil
}

// An error status used to hand the response back with its body open, and no
// caller closed it, so each failed request leaked its connection.
func TestSessionDoClosesBodyOnErrorStatus(t *testing.T) {
	session, err := NewSession(&Keys{}, 0, 5, 0, []string{"shodan"}, time.Second, "")
	require.NoError(t, err)
	tr := &trackingTransport{status: http.StatusForbidden}
	session.Client.HTTPClient.Transport = tr

	req, err := retryablehttp.NewRequest(http.MethodGet, "http://example.invalid/", nil)
	require.NoError(t, err)
	resp, err := session.Do(req, "shodan")
	require.Error(t, err)
	require.Nil(t, resp)
	require.EqualValues(t, 1, atomic.LoadInt32(&tr.opened))
	require.EqualValues(t, 1, atomic.LoadInt32(&tr.closed))
}
