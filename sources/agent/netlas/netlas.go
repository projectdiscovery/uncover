package netlas

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"

	"github.com/projectdiscovery/uncover/sources"
)

const (
	baseURL      = "https://app.netlas.io/"
	baseEndpoint = "api/responses/"
	contentType  = "application/json"
)

type Agent struct{}

func (agent *Agent) Name() string {
	return "netlas"
}

func (agent *Agent) Query(ctx context.Context, session *sources.Session, query *sources.Query) (chan sources.Result, error) {
	if session.Keys.NetlasToken == "" {
		return nil, errors.New("empty netlas keys")
	}

	results := make(chan sources.Result)

	go func() {
		defer close(results)

		numberOfResults := 0

		for {
			if ctx.Err() != nil {
				return
			}
			netlasRequest := &Request{
				Query: query.Query,
				Start: numberOfResults,
			}

			netlasResponse := agent.query(ctx, netlasRequest.buildURL(), session, results, query.Limit-numberOfResults)
			if netlasResponse == nil {
				break
			}

			numberOfResults += len(netlasResponse.Items)

			if sources.LimitReached(query.Limit, numberOfResults) || len(netlasResponse.Items) == 0 {
				break
			}
		}
	}()

	return results, nil
}

func (agent *Agent) query(ctx context.Context, URL string, session *sources.Session, results chan sources.Result, remaining int) *Response {
	resp, err := agent.queryURL(ctx, session, URL)
	if err != nil {
		sources.SendResult(ctx, results, sources.Result{Source: agent.Name(), Error: err})
		return nil
	}
	defer func() { _ = resp.Body.Close() }()

	netlasResponse := &Response{}
	if err := json.NewDecoder(resp.Body).Decode(netlasResponse); err != nil {
		sources.SendResult(ctx, results, sources.Result{Source: agent.Name(), Error: err})
		return nil
	}

	// emit at most the rows still wanted from the last page
	items := netlasResponse.Items
	if remaining > 0 && len(items) > remaining {
		items = items[:remaining]
	}
	for _, netlasResult := range items {
		result := sources.Result{Source: agent.Name()}
		result.IP = netlasResult.Data.IP
		result.Port = netlasResult.Data.Port
		result.Host = netlasResult.Data.Host
		raw, _ := json.Marshal(netlasResult)
		result.Raw = raw
		if !sources.SendResult(ctx, results, result) {
			return netlasResponse
		}
	}

	return netlasResponse
}

func (agent *Agent) queryURL(ctx context.Context, session *sources.Session, URL string) (*http.Response, error) {
	request, err := sources.NewHTTPRequest(
		ctx,
		http.MethodGet,
		URL,
		nil,
	)
	if err != nil {
		return nil, err
	}

	request.Header.Set("Content-Type", contentType)
	request.Header.Set("X-API-Key", session.Keys.NetlasToken)
	return session.Do(request, agent.Name())
}
