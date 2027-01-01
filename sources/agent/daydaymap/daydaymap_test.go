package daydaymap

import (
	"context"
	"fmt"
	"io"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/projectdiscovery/ratelimit"
	"github.com/projectdiscovery/uncover/sources"
	"github.com/stretchr/testify/require"
)

type staticTransport string

func (body staticTransport) RoundTrip(req *http.Request) (*http.Response, error) {
	return &http.Response{
		StatusCode: http.StatusOK,
		Header:     http.Header{"Content-Type": []string{"application/json"}},
		Body:       io.NopCloser(strings.NewReader(string(body))),
		Request:    req,
	}, nil
}

func TestResultURL(t *testing.T) {
	tests := []struct {
		ip      string
		port    int
		service string
		want    string
	}{
		{"192.0.2.1", 80, "http", "http://192.0.2.1"},
		{"192.0.2.1", 443, "https", "https://192.0.2.1"},
		{"192.0.2.1", 8080, "http", "http://192.0.2.1:8080"},
		{"192.0.2.1", 443, "http", "http://192.0.2.1:443"},
		{"192.0.2.1", 80, "https", "https://192.0.2.1:80"},
		{"2001:db8::1", 443, "https", "https://[2001:db8::1]"},
		{"2001:db8::1", 8443, "https", "https://[2001:db8::1]:8443"},
	}
	for _, tt := range tests {
		t.Run(tt.want, func(t *testing.T) {
			session, err := sources.NewSession(&sources.Keys{Daydaymap: "key"}, 0, 5, 0, []string{"daydaymap"}, time.Second, "")
			require.NoError(t, err)
			session.RateLimits, err = ratelimit.NewMultiLimiter(context.Background(), &ratelimit.Options{IsUnlimited: true, Key: "daydaymap"})
			require.NoError(t, err)
			session.Client.HTTPClient.Transport = staticTransport(fmt.Sprintf(
				`{"code":200,"data":{"total":1,"list":[{"ip":%q,"port":%d,"service":%q}]}}`, tt.ip, tt.port, tt.service))

			ch, err := (&Agent{}).Query(context.Background(), session, &sources.Query{Query: "test", Limit: 1})
			require.NoError(t, err)
			var urls []string
			for result := range ch {
				require.NoError(t, result.Error)
				urls = append(urls, result.Url)
			}
			require.Equal(t, []string{tt.want}, urls)
		})
	}
}
