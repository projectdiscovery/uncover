package sources

import (
	"context"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/projectdiscovery/retryablehttp-go"
	"github.com/stretchr/testify/require"
)

type seenKeys struct {
	mu   sync.Mutex
	keys []string
}

func (s *seenKeys) add(r *http.Request) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.keys = append(s.keys, r.Header.Get("X-QuakeToken")+"|"+r.Header.Get("User-Agent"))
}

func (s *seenKeys) get() []string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return append([]string(nil), s.keys...)
}

// An engine's API key header follows a redirect only to the same host or a
// subdomain of it, never to another host.
func TestSessionKeyHeadersStayOnTheRequestHost(t *testing.T) {
	var other seenKeys
	otherServer := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		other.add(r)
	}))
	t.Cleanup(otherServer.Close)
	_, otherPort, err := net.SplitHostPort(otherServer.Listener.Addr().String())
	require.NoError(t, err)

	var origin seenKeys
	originServer := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		origin.add(r)
		switch r.URL.Path {
		case "/same":
			http.Redirect(w, r, "/done", http.StatusFound)
		case "/cross":
			http.Redirect(w, r, "http://other.test:"+otherPort+"/stolen", http.StatusFound)
		}
	}))
	t.Cleanup(originServer.Close)

	session, err := NewSession(&Keys{}, 0, 5, 0, []string{"quake"}, time.Second, "")
	require.NoError(t, err)
	transport, ok := session.Client.HTTPClient.Transport.(*http.Transport)
	require.True(t, ok)
	transport.Proxy = nil
	dialer := &net.Dialer{}
	transport.DialContext = func(ctx context.Context, network, addr string) (net.Conn, error) {
		if strings.HasPrefix(addr, "other.test:") {
			addr = otherServer.Listener.Addr().String()
		}
		return dialer.DialContext(ctx, network, addr)
	}

	for _, path := range []string{"/same", "/cross"} {
		request, err := retryablehttp.NewRequest(http.MethodGet, originServer.URL+path, nil)
		require.NoError(t, err)
		request.Header.Set("X-QuakeToken", "s3cr3t")
		request.Header.Set("User-Agent", "uncover-test")
		resp, err := session.Do(request, "quake")
		require.NoError(t, err)
		_ = resp.Body.Close()
	}

	require.Equal(t, []string{"s3cr3t|uncover-test", "s3cr3t|uncover-test", "s3cr3t|uncover-test"}, origin.get(), "a same-host redirect keeps the key")
	require.Equal(t, []string{"|uncover-test"}, other.get(), "the other host must not receive the key")
}

func TestIsDomainOrSubdomain(t *testing.T) {
	require.True(t, isDomainOrSubdomain("api.quake.360.net", "api.quake.360.net"))
	require.True(t, isDomainOrSubdomain("v2.api.example.com", "api.example.com"))
	require.True(t, isDomainOrSubdomain("API.Example.com", "api.example.com"))
	require.False(t, isDomainOrSubdomain("example.com", "api.example.com"))
	require.False(t, isDomainOrSubdomain("evilapi.example.com", "api.example.com"))
	require.False(t, isDomainOrSubdomain("1.2.3.4", "2.3.4"))
	require.True(t, isDomainOrSubdomain("api.example.com.", "api.example.com"))
	require.True(t, isDomainOrSubdomain("xn--bcher-kva.example", "bücher.example"))
	require.True(t, isDomainOrSubdomain("api.bücher.example", "xn--bcher-kva.example"))
	// net/http dials api.xn--criminalip-p2fc.io, another domain, although
	// strings.ToLower maps U+0130 to "i".
	require.False(t, isDomainOrSubdomain("api.crİmİnalip.io", "api.criminalip.io"))
	require.True(t, isDomainOrSubdomain("api.example.com。", "api.example.com"))
}

func TestCheckRedirectStopsAfterTenRedirects(t *testing.T) {
	origin, err := http.NewRequest(http.MethodGet, "https://api.example.com/v1", nil)
	require.NoError(t, err)
	via := make([]*http.Request, 9)
	for i := range via {
		via[i] = origin
	}
	require.NoError(t, checkRedirect(origin, via))
	require.EqualError(t, checkRedirect(origin, append(via, origin)), "stopped after 10 redirects")
}

// A header stored under a non-canonical key must not survive a redirect to
// another host either.
func TestCheckRedirectDropsNonCanonicalKeys(t *testing.T) {
	origin, err := http.NewRequest(http.MethodGet, "https://api.example.com/v1", nil)
	require.NoError(t, err)
	next, err := http.NewRequest(http.MethodGet, "https://other.example/v1", nil)
	require.NoError(t, err)
	key := strings.ToLower("X-QuakeToken") // as a caller filling the map directly would
	next.Header[key] = []string{"secret"}
	next.Header.Set("User-Agent", "uncover")
	require.NoError(t, checkRedirect(next, []*http.Request{origin}))
	require.Empty(t, next.Header[key])
	require.Equal(t, "uncover", next.Header.Get("User-Agent"))
}

func TestCheckRedirectStripsHeadersOnHTTPSDowngrade(t *testing.T) {
	newReq := func(raw string, headers map[string]string) *http.Request {
		r, err := http.NewRequest(http.MethodGet, raw, nil)
		require.NoError(t, err)
		for k, v := range headers {
			r.Header.Set(k, v)
		}
		return r
	}

	t.Run("same-host https to http strips api key and auth", func(t *testing.T) {
		first := newReq("https://api.example.com/v1", map[string]string{
			"X-API-Key":     "s3cr3t",
			"Authorization": "Bearer s3cr3t",
			"Accept":        "application/json",
		})
		next := newReq("http://api.example.com/v1", map[string]string{
			"X-API-Key":     "s3cr3t",
			"Authorization": "Bearer s3cr3t",
			"Accept":        "application/json",
		})
		require.NoError(t, checkRedirect(next, []*http.Request{first}))
		require.Empty(t, next.Header.Get("X-API-Key"))
		require.Empty(t, next.Header.Get("Authorization"))
		require.Equal(t, "application/json", next.Header.Get("Accept"))
	})

	t.Run("downgrade after upgrade hop strips headers", func(t *testing.T) {
		first := newReq("http://api.example.com/v1", map[string]string{"X-API-Key": "s3cr3t"})
		mid := newReq("https://api.example.com/v1", map[string]string{"X-API-Key": "s3cr3t"})
		next := newReq("http://sub.api.example.com/v2", map[string]string{"X-API-Key": "s3cr3t"})
		require.NoError(t, checkRedirect(next, []*http.Request{first, mid}))
		require.Empty(t, next.Header.Get("X-API-Key"))
	})

	t.Run("same-host https redirect keeps headers", func(t *testing.T) {
		first := newReq("https://api.example.com/v1", map[string]string{"X-API-Key": "s3cr3t"})
		next := newReq("https://sub.api.example.com/v2", map[string]string{"X-API-Key": "s3cr3t"})
		require.NoError(t, checkRedirect(next, []*http.Request{first}))
		require.Equal(t, "s3cr3t", next.Header.Get("X-API-Key"))
	})

	t.Run("http to https upgrade keeps headers", func(t *testing.T) {
		first := newReq("http://api.example.com/v1", map[string]string{"X-API-Key": "s3cr3t"})
		next := newReq("https://api.example.com/v2", map[string]string{"X-API-Key": "s3cr3t"})
		require.NoError(t, checkRedirect(next, []*http.Request{first}))
		require.Equal(t, "s3cr3t", next.Header.Get("X-API-Key"))
	})

	t.Run("four-hop http-https-http-http strips headers", func(t *testing.T) {
		first := newReq("http://api.example.com/v1", map[string]string{"X-API-Key": "s3cr3t"})
		hop2 := newReq("https://api.example.com/v2", map[string]string{"X-API-Key": "s3cr3t"})
		hop3 := newReq("http://api.example.com/v3", nil)
		next := newReq("http://api.example.com/v4", map[string]string{"X-API-Key": "s3cr3t"})
		require.NoError(t, checkRedirect(next, []*http.Request{first, hop2, hop3}))
		require.Empty(t, next.Header.Get("X-API-Key"))
	})

	t.Run("zoned ipv6 is never a subdomain", func(t *testing.T) {
		require.False(t, isDomainOrSubdomain("2001:db8::1%.api.example.com", "api.example.com"))
		require.False(t, isDomainOrSubdomain("::1%25.api.example.com", "api.example.com"))
	})
}

// A redirect chain that leaves the engine's host and comes back must not
// carry the keys on the way back either: that hop goes where the other host
// chose.
func TestCheckRedirectKeepsKeysOffAfterLeavingTheHost(t *testing.T) {
	newReq := func(u string) *http.Request {
		r, err := http.NewRequest(http.MethodGet, u, nil)
		require.NoError(t, err)
		return r
	}
	back := newReq("https://api.example.com/chosen")
	back.Header.Set("X-QuakeToken", "secret")
	back.Header.Set("User-Agent", "uncover")
	via := []*http.Request{newReq("https://api.example.com/v1"), newReq("https://other.example/hop")}
	require.NoError(t, checkRedirect(back, via))
	require.Empty(t, back.Header.Get("X-QuakeToken"))
	require.Equal(t, "uncover", back.Header.Get("User-Agent"))

	stay := newReq("https://api.example.com/c")
	stay.Header.Set("X-QuakeToken", "secret")
	require.NoError(t, checkRedirect(stay, []*http.Request{newReq("https://api.example.com/v1"), newReq("https://v2.api.example.com/b")}))
	require.Equal(t, "secret", stay.Header.Get("X-QuakeToken"))
}

// A hop from https to plain http drops the keys, also on the same host, and
// they stay off when a later hop goes back to https.
func TestCheckRedirectDropsKeysOnAnyDowngrade(t *testing.T) {
	run := func(chain ...string) string {
		via := make([]*http.Request, 0, len(chain)-1)
		for _, u := range chain[:len(chain)-1] {
			r, err := http.NewRequest(http.MethodGet, u, nil)
			require.NoError(t, err)
			via = append(via, r)
		}
		next, err := http.NewRequest(http.MethodGet, chain[len(chain)-1], nil)
		require.NoError(t, err)
		next.Header.Set("X-QuakeToken", "secret")
		require.NoError(t, checkRedirect(next, via))
		return next.Header.Get("X-QuakeToken")
	}
	require.Empty(t, run("https://api.example.com/a", "http://api.example.com/b"))
	require.Empty(t, run("https://api.example.com/a", "http://api.example.com/b", "https://api.example.com/c"))
	require.Empty(t, run("http://api.example.com/a", "https://api.example.com/b", "http://api.example.com/c"))
	require.Equal(t, "secret", run("https://api.example.com/a", "https://v2.api.example.com/b"))
	require.Equal(t, "secret", run("http://api.example.com/a", "http://api.example.com/b"))
}
