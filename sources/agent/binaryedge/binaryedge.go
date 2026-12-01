package binaryedge

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/url"

	"github.com/projectdiscovery/uncover/sources"
)

var (
	URL = "https://api.binaryedge.io/v2/query/ip/%s"
)

// maxPages mirrors the API page cap documented for the query endpoints.
const maxPages = 500

type Agent struct{}

func (agent *Agent) Name() string {
	return "binaryedge"
}

func (agent *Agent) Query(ctx context.Context, session *sources.Session, query *sources.Query) (chan sources.Result, error) {
	if session.Keys.BinaryEdgeToken == "" {
		return nil, errors.New("empty binaryedge token")
	}

	results := make(chan sources.Result)
	go func() {
		defer close(results)

		numberOfResults := 0
		for page := 1; page <= maxPages; page++ {
			if ctx.Err() != nil {
				return
			}
			apiResponse, ok := agent.query(ctx, session, query.Query, page, results)
			if !ok {
				return
			}
			if len(apiResponse.Events) == 0 {
				return
			}

			pageEmpty := true
			for _, event := range apiResponse.Events {
				for _, item := range event.Results {
					if query.Limit > 0 && numberOfResults >= query.Limit {
						return
					}
					output := sources.Result{
						Source: agent.Name(),
						IP:     item.Target.IP,
						Port:   item.Target.Port,
					}
					if raw, err := json.Marshal(item); err == nil {
						output.Raw = raw
					}
					if !sources.SendResult(ctx, results, output) {
						return
					}
					numberOfResults++
					pageEmpty = false
				}
			}
			// a page with events but no result rows only wastes credits
			// when paged further, and the total counts events, not rows.
			if pageEmpty {
				return
			}
		}
	}()

	return results, nil
}

// query fetches one page of results for the target. It reports false when
// the page could not be read; the error is already sent as a result.
func (agent *Agent) query(ctx context.Context, session *sources.Session, searchQuery string, page int, results chan sources.Result) (*BinaryedgeResponse, bool) {
	resp, err := agent.queryURL(ctx, session, URL, searchQuery, page)
	if err != nil {
		sources.SendResult(ctx, results, sources.Result{Source: agent.Name(), Error: err})
		return nil, false
	}
	defer func() {
		_ = resp.Body.Close()
	}()

	var apiResponse BinaryedgeResponse
	if err := json.NewDecoder(resp.Body).Decode(&apiResponse); err != nil {
		sources.SendResult(ctx, results, sources.Result{Source: agent.Name(), Error: err})
		return nil, false
	}
	return &apiResponse, true
}

func (agent *Agent) queryURL(ctx context.Context, session *sources.Session, baseURL, searchQuery string, page int) (*http.Response, error) {
	urlWithQuery := fmt.Sprintf(baseURL, url.QueryEscape(searchQuery))
	if page > 1 {
		urlWithQuery += fmt.Sprintf("?page=%d", page)
	}
	request, err := sources.NewHTTPRequest(ctx, http.MethodGet, urlWithQuery, nil)
	if err != nil {
		return nil, err
	}
	request.Header.Set("X-Key", session.Keys.BinaryEdgeToken)
	return session.Do(request, agent.Name())
}
