package sources

import (
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"strings"
	"time"

	"github.com/projectdiscovery/ratelimit"
	"github.com/projectdiscovery/retryablehttp-go"
	"github.com/projectdiscovery/utils/errkit"
	"golang.org/x/net/idna"
)

// DefaultRateLimits of all/most of sources are hardcoded by default to improve performance
// engine is not present in default ratelimits then user given ratelimit from cli options is used
var DefaultRateLimits = map[string]*ratelimit.Options{
	"shodan":     {Key: "shodan", MaxCount: 1, Duration: time.Second},
	"shodan-idb": {Key: "shodan-idb", MaxCount: 1, Duration: time.Second},
	"fofa":       {Key: "fofa", MaxCount: 1, Duration: time.Second},
	"censys":     {Key: "censys", MaxCount: 1, Duration: 3 * time.Second},
	"quake":      {Key: "quake", MaxCount: 1, Duration: time.Second},
	"hunter":     {Key: "hunter", MaxCount: 15, Duration: time.Second},
	"zoomeye":    {Key: "zoomeye", MaxCount: 1, Duration: time.Second},
	"netlas":     {Key: "netlas", MaxCount: 1, Duration: time.Second},
	"criminalip": {Key: "criminalip", MaxCount: 1, Duration: time.Second},
	"publicwww":  {Key: "publicwww", MaxCount: 1, Duration: time.Minute},
	"hunterhow":  {Key: "hunterhow", MaxCount: 1, Duration: 3 * time.Second},
	"google":     {Key: "google", MaxCount: 1, Duration: 3 * time.Second},
	"odin":       {Key: "odin", MaxCount: 1, Duration: time.Second},
	"onyphe":     {Key: "onyphe", MaxCount: 1, Duration: time.Second},
	"driftnet":   {Key: "driftnet", MaxCount: 5, Duration: time.Second},
	"greynoise":  {Key: "greynoise", MaxCount: 1, Duration: time.Second},
	"nerdydata":  {Key: "nerdydata", MaxCount: 1, Duration: time.Second},
	// Anonymous API, documented at 600 req/min; 5/s leaves headroom.
	"scanmalware": {Key: "scanmalware", MaxCount: 5, Duration: time.Second},
	// the anonymous tier allows 5 requests/min per IP; keyed plans allow more
	"subdomaincenter": {Key: "subdomaincenter", MaxCount: 5, Duration: time.Minute},
}

// Session handles session agent sessions
type Session struct {
	Keys       *Keys
	Client     *retryablehttp.Client
	RetryMax   int
	RateLimits *ratelimit.MultiLimiter
}

func NewSession(keys *Keys, retryMax, timeout, rateLimit int, engines []string, duration time.Duration, proxy string) (*Session, error) {
	Transport := &http.Transport{
		MaxIdleConns:        100,
		MaxIdleConnsPerHost: 100,
		// Certificates are verified. A host that cannot present a valid chain
		// is not a source to send an API key or a query to, and the transport
		// default is to reject it.
		TLSClientConfig: &tls.Config{
			MinVersion: tls.VersionTLS12,
		},
		ResponseHeaderTimeout: time.Duration(timeout) * time.Second,
		Proxy: func(req *http.Request) (*url.URL, error) {
			if proxy != "" {
				if proxyURL, err := url.Parse(proxy); err == nil {
					return http.ProxyURL(proxyURL)(req)
				}
			}
			return http.ProxyFromEnvironment(req)
		},
	}

	httpclient := &http.Client{
		Transport:     Transport,
		Timeout:       time.Duration(timeout) * time.Second,
		CheckRedirect: checkRedirect,
	}

	options := retryablehttp.Options{RetryMax: retryMax}
	options.RetryWaitMax = time.Duration(timeout) * time.Second
	client := retryablehttp.NewWithHTTPClient(httpclient, options)

	session := &Session{
		Client:   client,
		Keys:     keys,
		RetryMax: retryMax,
	}

	var defaultRatelimit *ratelimit.Options
	switch {
	case rateLimit > 0:
		defaultRatelimit = &ratelimit.Options{Key: "default", MaxCount: uint(rateLimit), Duration: duration}
	default:
		defaultRatelimit = &ratelimit.Options{IsUnlimited: true, Key: "default"}
	}

	var err error
	session.RateLimits, err = ratelimit.NewMultiLimiter(context.Background(), defaultRatelimit)
	if err != nil {
		return nil, err
	}

	// setup ratelimit of all engines
	for _, engine := range engines {
		rateLimitOpts := DefaultRateLimits[engine]
		if rateLimitOpts == nil {
			// fallback to using default ratelimit
			rateLimitOpts = defaultRatelimit
			rateLimitOpts.Key = engine
		}
		if err = session.RateLimits.Add(rateLimitOpts); err != nil {
			errx := errkit.FromError(err)
			errx.Msgf("failed to setup ratelimit of %v got %v", engine, err)
			return nil, errx
		}
	}

	return session, nil
}

// redirectSafeHeaders are the request headers that may follow a redirect to
// another host. Engines send their API keys in headers of their own, such as
// X-API-Key, X-QuakeToken or API-KEY.
var redirectSafeHeaders = map[string]struct{}{
	"Accept":          {},
	"Accept-Encoding": {},
	"Accept-Language": {},
	"Content-Type":    {},
	"User-Agent":      {},
}

// checkRedirect keeps an engine's headers on the host the request was sent
// to. net/http copies every header to a redirect target and drops only
// Authorization, Cookie and the like when the host changes, so an API key in
// any other header followed a redirect to another host. A redirect to the
// same host, or to a subdomain of it, keeps them, as net/http does for its
// own sensitive headers.
func checkRedirect(req *http.Request, via []*http.Request) error {
	if len(via) >= 10 {
		return errors.New("stopped after 10 redirects")
	}
	if len(via) == 0 || req.URL == nil || via[0].URL == nil {
		return nil
	}
	if !isDowngraded(req, via) && staysOnHost(req, via) {
		return nil
	}
	for name := range req.Header {
		if _, ok := redirectSafeHeaders[http.CanonicalHeaderKey(name)]; !ok {
			delete(req.Header, name)
		}
	}
	return nil
}

// staysOnHost reports whether every hop after the first request, req last,
// went to the first request's host or a subdomain of it, and none went from
// https to plain http. net/http copies the headers of the first request again
// for each redirect, so a chain that leaves the host, or drops to http, and
// then comes back would otherwise get the keys back.
func staysOnHost(req *http.Request, via []*http.Request) bool {
	host := via[0].URL.Hostname()
	sawHTTPS := strings.EqualFold(via[0].URL.Scheme, "https")
	for _, hop := range append(via[1:len(via):len(via)], req) {
		if hop.URL == nil || !isDomainOrSubdomain(hop.URL.Hostname(), host) {
			return false
		}
		if strings.EqualFold(hop.URL.Scheme, "https") {
			sawHTTPS = true
		} else if sawHTTPS {
			return false
		}
	}
	return true
}

func isDowngraded(req *http.Request, via []*http.Request) bool {
	if strings.EqualFold(req.URL.Scheme, "https") {
		return false
	}
	for _, hop := range via {
		if hop.URL != nil && strings.EqualFold(hop.URL.Scheme, "https") {
			return true
		}
	}
	return false
}

// isDomainOrSubdomain reports whether sub is parent or a subdomain of it. An
// IP address has no subdomains.
func isDomainOrSubdomain(sub, parent string) bool {
	sub, parent = normalizeHost(sub), normalizeHost(parent)
	if sub == parent {
		return true
	}
	if strings.ContainsAny(sub, ":%") || net.ParseIP(parent) != nil || net.ParseIP(sub) != nil {
		return false
	}
	return strings.HasSuffix(sub, "."+parent)
}

// normalizeHost lowercases host, drops one trailing root dot and converts an
// internationalized name to its ASCII form, so that equal names compare equal.
func normalizeHost(host string) string {
	// Convert first, as net/http does before it dials: lowercasing first
	// turns U+0130 into "i", so a name net/http dials as xn--… would
	// compare equal to the request host.
	if ascii, err := idna.Lookup.ToASCII(host); err == nil {
		host = ascii
	}
	return strings.TrimSuffix(strings.ToLower(host), ".")
}

func (s *Session) Do(request *retryablehttp.Request, source string) (*http.Response, error) {
	err := s.RateLimits.Take(source)
	if err != nil {
		return nil, err
	}
	// close request connection (does not reuse connections)
	request.Close = true
	resp, err := s.Client.Do(request)
	if err != nil {
		return nil, err
	}
	if resp.StatusCode != http.StatusOK {
		// no caller reads the body of a failed response and none closed it,
		// so every error status leaked the connection
		_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 4096))
		_ = resp.Body.Close()
		return nil, fmt.Errorf("unexpected status code %d received from %s", resp.StatusCode, redactedRequestURL(request))
	}
	return resp, nil
}

// credentialQueryParams are query parameter names engines use to pass API
// keys in the URL (shodan, fofa, hunter and google all do).
var credentialQueryParams = map[string]struct{}{
	"key":     {},
	"api-key": {},
	"apikey":  {},
	"api_key": {},
	"token":   {},
	"secret":  {},
}

// redactedRequestURL returns the request URL with the values of
// credential-named query parameters masked, so errors built from it are
// safe to print and paste into issue reports.
func redactedRequestURL(request *retryablehttp.Request) string {
	if request == nil {
		return ""
	}
	parsed, err := url.Parse(request.String())
	if err != nil {
		return ""
	}
	query := parsed.Query()
	for name, values := range query {
		if _, ok := credentialQueryParams[strings.ToLower(name)]; !ok {
			continue
		}
		for i := range values {
			values[i] = "xxxxx"
		}
	}
	parsed.RawQuery = query.Encode()
	return parsed.String()
}
