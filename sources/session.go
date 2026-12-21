package sources

import (
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"regexp"
	"sort"
	"strings"
	"time"

	"github.com/projectdiscovery/ratelimit"
	"github.com/projectdiscovery/retryablehttp-go"
	"github.com/projectdiscovery/utils/errkit"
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
		Transport: Transport,
		Timeout:   time.Duration(timeout) * time.Second,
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

func (s *Session) Do(request *retryablehttp.Request, source string) (*http.Response, error) {
	err := s.RateLimits.Take(source)
	if err != nil {
		return nil, err
	}
	// close request connection (does not reuse connections)
	request.Close = true
	resp, err := s.Client.Do(request)
	if err != nil {
		// a failed request names its URL, API key included
		return nil, redactRequestError(err)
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
// credentialValueInURL matches a non-empty credential query value inside the
// text of an error, raw or escaped, so only that value is masked and the rest
// of the message, such as the host and port, stays as it was.
var credentialValueInURL = func() *regexp.Regexp {
	names := make([]string, 0, len(credentialQueryParams))
	for name := range credentialQueryParams {
		names = append(names, regexp.QuoteMeta(name))
	}
	sort.Strings(names)
	return regexp.MustCompile(`(?i)[?&;](?:` + strings.Join(names, "|") + `)=[^&#\s"'<>]+`)
}()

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

// redactedError is an error whose message has the request's credential query
// values masked. Timeout and Temporary are forwarded, but not Unwrap, which
// would hand out the original message.
type redactedError struct {
	msg string
	err error
}

func (e *redactedError) Error() string { return e.msg }

func (e *redactedError) Timeout() bool {
	var t interface{ Timeout() bool }
	return errors.As(e.err, &t) && t.Timeout()
}

func (e *redactedError) Temporary() bool {
	var t interface{ Temporary() bool }
	return errors.As(e.err, &t) && t.Temporary()
}

// redactRequestError masks, in err's message, the values of credential-named
// query parameters exactly as they appear there, escaped or not. A transport
// error such as a timeout or a refused connection prints the whole request
// URL. Only the value spans change, in one pass, so the address, the port
// and the rest of the message stay readable.
func redactRequestError(err error) error {
	if err == nil {
		return err
	}
	msg := err.Error()
	redacted := credentialValueInURL.ReplaceAllStringFunc(msg, func(match string) string {
		name, _, _ := strings.Cut(match, "=")
		return name + "=xxxxx"
	})
	if redacted == msg {
		return err
	}
	return &redactedError{msg: redacted, err: err}
}
