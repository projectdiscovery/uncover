package sources_test

import (
	"context"
	"fmt"
	"io"
	"net/http"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/projectdiscovery/uncover/sources"
	"github.com/projectdiscovery/uncover/sources/agent/daydaymap"
	"github.com/projectdiscovery/uncover/sources/agent/fofa"
	"github.com/projectdiscovery/uncover/sources/agent/nerdydata"
	"github.com/projectdiscovery/uncover/sources/agent/netlas"
	"github.com/projectdiscovery/uncover/sources/agent/odin"
	"github.com/projectdiscovery/uncover/sources/agent/quake"
	"github.com/projectdiscovery/uncover/sources/agent/scanmalware"
	"github.com/projectdiscovery/uncover/sources/agent/searchapi"
	"github.com/projectdiscovery/uncover/sources/agent/shodan"
	"github.com/projectdiscovery/uncover/sources/agent/zoomeye"
	"github.com/stretchr/testify/require"
)

// pagingTransport answers the first request with the agent's first page and
// every later request with an empty page, so the number of requests is the
// number of pages the agent asked for.
type pagingTransport struct {
	firstPage string
	laterPage string
	requests  atomic.Int32
}

func (p *pagingTransport) RoundTrip(req *http.Request) (*http.Response, error) {
	n := p.requests.Add(1)
	body := p.laterPage
	if body == "" {
		body = "{}"
	}
	if n == 1 {
		body = p.firstPage
	}
	return &http.Response{
		StatusCode: http.StatusOK,
		Header:     http.Header{"Content-Type": []string{"application/json"}},
		Body:       io.NopCloser(strings.NewReader(body)),
		Request:    req,
	}, nil
}

// scanmalwarePage is a full page, because that agent also stops on a short
// page: only a full one asks it to go on to the next.
func scanmalwarePage() string {
	var b strings.Builder
	b.WriteString(`{"results":[`)
	for i := 0; i < 100; i++ {
		if i > 0 {
			b.WriteString(",")
		}
		fmt.Fprintf(&b, `{"url":"https://host%d.example","status":"200"}`, i)
	}
	b.WriteString("]}")
	return b.String()
}

type pagingAgent struct {
	name      string
	agent     sources.Agent
	keys      sources.Keys
	firstPage string
	laterPage string
}

// One row per agent that pages. A library caller that leaves Limit at its zero
// value expects every result; before the fix every one of these stopped after
// the first page, because "collected >= 0" is true as soon as one page landed.
func pagingAgents() []pagingAgent {
	keys := sources.Keys{
		Shodan:         "key",
		QuakeToken:     "key",
		NetlasToken:    "key",
		ZoomEyeToken:   "key",
		ZoomEyeHost:    "https://api.zoomeye.ai",
		Daydaymap:      "key",
		FofaEmail:      "user@example.com",
		FofaKey:        "key",
		OdinToken:      "key",
		NerdyDataToken: "key",
		SearchApiKey:   "key",
	}
	return []pagingAgent{
		{"shodan", &shodan.Agent{}, keys, `{"total":10,"matches":[{"ip_str":"192.0.2.1","port":80,"hostnames":["a.example"]},{"ip_str":"192.0.2.2","port":81,"hostnames":["b.example"]}]}`, ""},
		{"quake", &quake.Agent{}, keys, `{"data":[{"ip":"192.0.2.1","port":80,"hostname":"a.example"},{"ip":"192.0.2.2","port":81,"hostname":"b.example"}],"meta":{"pagination":{"count":2,"page_index":1,"page_size":2,"total":10}}}`, ""},
		{"netlas", &netlas.Agent{}, keys, `{"items":[{"data":{"ip":"192.0.2.1"}},{"data":{"ip":"192.0.2.2"}}]}`, ""},
		{"zoomeye", &zoomeye.Agent{}, keys, `{"total":10,"data":[{"ip":"192.0.2.1","port":80,"hostname":"a.example"},{"ip":"192.0.2.2","port":81,"hostname":"b.example"}]}`, ""},
		{"daydaymap", &daydaymap.Agent{}, keys, `{"code":200,"data":{"list":[{"ip":"192.0.2.1","port":"80"},{"ip":"192.0.2.2","port":"81"}],"page":1,"page_size":2,"total":10}}`, `{"code":200,"data":{"list":[]}}`},
		{"fofa", &fofa.Agent{}, keys, `{"error":false,"results":[["192.0.2.1","80","a.example"],["192.0.2.2","81","b.example"]],"size":10}`, ""},
		{"odin", &odin.Agent{}, keys, `{"success":true,"pagination":{"total":10},"data":[{"ip":"192.0.2.1","services":[{"port":80,"protocol":"http","name":"http"}]},{"ip":"192.0.2.2","services":[{"port":81,"protocol":"http","name":"http"}]}]}`, ""},
		{"nerdydata", &nerdydata.Agent{}, keys, `{"total":10,"sites":[{"url":"https://a.example"},{"url":"https://b.example"}],"next_page":"cursor"}`, ""},
		{"scanmalware", &scanmalware.Agent{}, keys, scanmalwarePage(), ""},
		{"searchapi", &searchapi.Agent{}, keys, `{"organic_results":[{"link":"https://a.example/"},{"link":"https://b.example/"}]}`, ""},
	}
}

func TestQueryWithNoLimitPagesThroughEveryResult(t *testing.T) {
	for _, row := range pagingAgents() {
		t.Run(row.name, func(t *testing.T) {
			transport := &pagingTransport{firstPage: row.firstPage, laterPage: row.laterPage}
			session, err := sources.NewSession(&row.keys, 0, 5, 600, []string{row.name}, time.Second, "")
			require.NoError(t, err)
			session.Client.HTTPClient.Transport = transport

			ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
			defer cancel()

			results, err := row.agent.Query(ctx, session, &sources.Query{Query: "test"})
			require.NoError(t, err)
			for result := range results {
				require.NoError(t, result.Error)
			}
			require.GreaterOrEqual(t, transport.requests.Load(), int32(2),
				"a query with no limit asks for the next page instead of stopping at the first")
		})
	}
}

func TestQueryWithALimitStopsAtIt(t *testing.T) {
	for _, row := range pagingAgents() {
		t.Run(row.name, func(t *testing.T) {
			transport := &pagingTransport{firstPage: row.firstPage, laterPage: row.laterPage}
			session, err := sources.NewSession(&row.keys, 0, 5, 600, []string{row.name}, time.Second, "")
			require.NoError(t, err)
			session.Client.HTTPClient.Transport = transport

			ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
			defer cancel()

			results, err := row.agent.Query(ctx, session, &sources.Query{Query: "test", Limit: 1})
			require.NoError(t, err)
			for result := range results {
				require.NoError(t, result.Error)
			}
			require.Equal(t, int32(1), transport.requests.Load(),
				"the first page already satisfies a limit of one")
		})
	}
}
