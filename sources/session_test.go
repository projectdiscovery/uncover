package sources

import (
	"crypto/x509"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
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

func TestSessionVerifiesServerCertificates(t *testing.T) {
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusOK)
	}))
	defer srv.Close()

	session, err := NewSession(&Keys{}, 0, 5, 60, []string{"shodan"}, time.Second, "")
	require.NoError(t, err)

	request, err := retryablehttp.NewRequest(http.MethodGet, srv.URL, nil)
	require.NoError(t, err)
	_, err = session.Do(request, "shodan")
	require.Error(t, err, "a self-signed certificate must not be accepted")
	require.Contains(t, strings.ToLower(err.Error()), "certificate")
}

func TestSessionAcceptsATrustedCertificate(t *testing.T) {
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusOK)
	}))
	defer srv.Close()

	session, err := NewSession(&Keys{}, 0, 5, 60, []string{"shodan"}, time.Second, "")
	require.NoError(t, err)

	// trust exactly the certificate this server presents, so the request only
	// succeeds when the chain is actually verified
	pool := x509.NewCertPool()
	pool.AddCert(srv.Certificate())
	transport, ok := session.Client.HTTPClient.Transport.(*http.Transport)
	require.True(t, ok)
	transport.TLSClientConfig.RootCAs = pool

	request, err := retryablehttp.NewRequest(http.MethodGet, srv.URL, nil)
	require.NoError(t, err)
	resp, err := session.Do(request, "shodan")
	require.NoError(t, err)
	require.Equal(t, http.StatusOK, resp.StatusCode)
	_ = resp.Body.Close()
}

// A transport failure, such as a refused connection or a timeout, used to
// return the client's error as is, and that error prints the request URL with
// the API key in it.
func TestSessionTransportErrorRedactsCredentialParams(t *testing.T) {
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	require.NoError(t, err)
	addr := listener.Addr().String()
	require.NoError(t, listener.Close()) // nothing listens there any more

	session, err := NewSession(&Keys{}, 0, 5, 0, []string{"shodan"}, time.Second, "")
	require.NoError(t, err)

	request, err := retryablehttp.NewRequest(http.MethodGet,
		"http://"+addr+"/search?key=SECRET-TOKEN&query=visible-term&api-key=ANOTHER%2FSECRET", nil)
	require.NoError(t, err)

	_, err = session.Do(request, "shodan")
	require.Error(t, err)
	require.NotContains(t, err.Error(), "SECRET-TOKEN", "api key leaked into error output")
	require.NotContains(t, err.Error(), "ANOTHER", "api key leaked into error output")
	require.Contains(t, err.Error(), "visible-term", "non-credential query params should stay for debugging")
}

func TestRedactRequestErrorMasksOnlyCredentialValues(t *testing.T) {
	cases := []struct {
		name, msg, want string
	}{
		{
			name: "lowercase escape",
			msg:  `Get "http://h/search?api-key=ANOTHER%2fSECRET&key=%53ECRET&q=x": refused`,
			want: `Get "http://h/search?api-key=xxxxx&key=xxxxx&q=x": refused`,
		},
		{
			name: "short key keeps address",
			msg:  `Get "http://127.0.0.1:12341/?key=1": dial tcp 127.0.0.1:12341: connect: connection refused`,
			want: `Get "http://127.0.0.1:12341/?key=xxxxx": dial tcp 127.0.0.1:12341: connect: connection refused`,
		},
		{
			name: "apostrophe in value",
			msg:  `Get "http://h/?key='SECRET&q=visible&token=PRE'SECRET": refused`,
			want: `Get "http://h/?key=xxxxx&q=visible&token=xxxxx": refused`,
		},
		{
			name: "encoded parameter name",
			msg:  `Get "http://h/?k%65y=SECRET&q=visible": refused`,
			want: `Get "http://h/?k%65y=xxxxx&q=visible": refused`,
		},
		{
			name: "repeated values",
			msg:  `GET http://h/?key=x&key=x&key=x&key=x giving up: Get "http://h/?key=x&key=x&key=x&key=x": refused`,
			want: `GET http://h/?key=xxxxx&key=xxxxx&key=xxxxx&key=xxxxx giving up: Get "http://h/?key=xxxxx&key=xxxxx&key=xxxxx&key=xxxxx": refused`,
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			require.Equal(t, tc.want, redactRequestError(nil, errors.New(tc.msg)).Error())
		})
	}
}

// A raw credential value may hold bytes that end a parameter in the error's
// text: a semicolon, a quote or an angle bracket. The value is masked by the
// request URL's own query boundaries, in both the raw form retryablehttp
// prints and the quoted form of url.Error.
func TestRedactRequestErrorMasksWholeRawValues(t *testing.T) {
	for _, secret := range []string{"PREFIX;SECRET", ";SECRET", `SEC"RET`, "SEC<RET>", "SEC%3BRET", "SEC'RET"} {
		t.Run(secret, func(t *testing.T) {
			request, err := retryablehttp.NewRequest(http.MethodGet, "http://127.0.0.1:12341/search?key="+secret+"&q=visible", nil)
			require.NoError(t, err)
			inner := &url.Error{Op: "Get", URL: request.Request.URL.String(), Err: errors.New("connection refused")}
			wrapped := fmt.Errorf("%s %s giving up after 1 attempts: %w", request.Method, request.String(), inner)
			raw, quoted := request.String(), fmt.Sprintf("%q", request.Request.URL.String())
			require.Contains(t, raw, secret, "raw rendering should hold the credential before redaction")
			require.Contains(t, wrapped.Error(), raw)
			require.Contains(t, wrapped.Error(), quoted)

			got := redactRequestError(request, wrapped).Error()
			require.NotContains(t, got, "RET")
			require.Equal(t, 2, strings.Count(got, "key=xxxxx"), got)
			require.Contains(t, got, "q=visible")
			require.Contains(t, got, "127.0.0.1:12341")
		})
	}
}

// After a redirect, url.Error carries the redirect target, not the request
// URL. A credential in the target's query is masked whole too.
func TestRedactRequestErrorMasksRedirectTarget(t *testing.T) {
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	require.NoError(t, err)
	closed := listener.Addr().String()
	require.NoError(t, listener.Close())

	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, "http://"+closed+"/next?"+r.URL.RawQuery, http.StatusFound)
	}))
	defer server.Close()

	session, err := NewSession(&Keys{}, 0, 5, 0, []string{"shodan"}, time.Second, "")
	require.NoError(t, err)
	request, err := retryablehttp.NewRequest(http.MethodGet, server.URL+`/start?key=SEC"RET&q=visible`, nil)
	require.NoError(t, err)

	_, err = session.Do(request, "shodan")
	require.Error(t, err)
	require.Contains(t, err.Error(), closed+"/next", "the error should name the redirect target")
	require.NotContains(t, err.Error(), "RET")
	require.Contains(t, err.Error(), "q=visible")
}

// A redirect target can be a prefix-sharing URL, or appear only in the text of
// a parse error. Both are masked whole.
func TestRedactRequestErrorMasksRedirectTargetsInText(t *testing.T) {
	t.Run("target extends the request URL", func(t *testing.T) {
		request, err := retryablehttp.NewRequest(http.MethodGet, "http://h/start?key=SEC", nil)
		require.NoError(t, err)
		target := `http://h/start?key=SEC"RET&q=visible`
		inner := &url.Error{Op: "Get", URL: target, Err: errors.New("connection refused")}
		wrapped := fmt.Errorf("%s %s giving up after 1 attempts: %w", request.Method, request.String(), inner)
		got := redactRequestError(request, wrapped).Error()
		require.NotContains(t, got, "SEC")
		require.NotContains(t, got, "RET")
		require.Contains(t, got, "q=visible")
	})
	t.Run("target only in parse error text", func(t *testing.T) {
		request, err := retryablehttp.NewRequest(http.MethodGet, "http://h/start?q=x", nil)
		require.NoError(t, err)
		location := `/bad%zz?key=SECRET&q=visible`
		parseErr := &url.Error{Op: "parse", URL: location, Err: url.EscapeError("%zz")}
		inner := &url.Error{Op: "Get", URL: request.Request.URL.String(), Err: fmt.Errorf("failed to parse Location header %q: %v", location, parseErr)}
		got := redactRequestError(request, inner).Error()
		require.NotContains(t, got, "SECRET")
		require.Contains(t, got, "q=visible")
		require.Contains(t, got, "invalid URL escape")
	})
}

// The redirect target is text that a server controls. Masking it must stay
// linear however many quotes it holds.
func TestRedactRequestErrorIsLinearInQuotes(t *testing.T) {
	request, err := retryablehttp.NewRequest(http.MethodGet, "http://h/start?key=SECRET", nil)
	require.NoError(t, err)
	location := "/x?" + strings.Repeat(`"`, 200_000)
	inner := &url.Error{Op: "Get", URL: "http://h/start?key=SECRET", Err: fmt.Errorf("failed to parse Location header %q: bad", location)}
	start := time.Now()
	got := redactRequestError(request, inner).Error()
	require.Less(t, time.Since(start), 2*time.Second, "masking took too long")
	require.NotContains(t, got, "SECRET")
}

func TestRedactedErrorForwardsTimeout(t *testing.T) {
	err := redactRequestError(nil, &url.Error{Op: "Get", URL: "http://example.com/?key=SECRET", Err: timeoutErr{}})
	require.NotContains(t, err.Error(), "SECRET")
	var timeout interface{ Timeout() bool }
	require.ErrorAs(t, err, &timeout)
	require.True(t, timeout.Timeout())
}

type timeoutErr struct{}

func (timeoutErr) Error() string   { return "i/o timeout" }
func (timeoutErr) Timeout() bool   { return true }
func (timeoutErr) Temporary() bool { return true }
