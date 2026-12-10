package shodan

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/url"

	"errors"

	"github.com/projectdiscovery/uncover/sources"
)

// URL is a var so a test can point it at a local server.
var URL = "https://api.shodan.io/shodan/host/search?key=%s&query=%s&page=%d"

type Agent struct{}

func (agent *Agent) Name() string {
	return "shodan"
}

func (agent *Agent) Query(ctx context.Context, session *sources.Session, query *sources.Query) (chan sources.Result, error) {
	if session.Keys.Shodan == "" {
		return nil, errors.New("empty shodan keys")
	}
	results := make(chan sources.Result)

	go func() {
		defer close(results)

		currentPage := 1
		var numberOfResults, totalResults int
		for {
			if ctx.Err() != nil {
				return
			}
			shodanRequest := &ShodanRequest{
				Query: query.Query,
				Page:  currentPage,
			}

			shodanResponse := agent.query(ctx, URL, session, shodanRequest, results, query.Limit-numberOfResults)
			if shodanResponse == nil {
				break
			}
			currentPage++
			numberOfResults += len(shodanResponse.Results)
			if totalResults == 0 {
				totalResults = shodanResponse.Total
			}

			if sources.LimitReached(query.Limit, numberOfResults) || numberOfResults >= totalResults || len(shodanResponse.Results) == 0 {
				break
			}
		}
	}()

	return results, nil
}

func (agent *Agent) queryURL(ctx context.Context, session *sources.Session, URL string, shodanRequest *ShodanRequest) (*http.Response, error) {
	shodanURL := fmt.Sprintf(URL, session.Keys.Shodan, url.QueryEscape(shodanRequest.Query), shodanRequest.Page)
	request, err := sources.NewHTTPRequest(ctx, http.MethodGet, shodanURL, nil)
	if err != nil {
		return nil, err
	}
	return session.Do(request, agent.Name())
}

func (agent *Agent) query(ctx context.Context, URL string, session *sources.Session, shodanRequest *ShodanRequest, results chan sources.Result, remaining int) *ShodanResponse {
	resp, err := agent.queryURL(ctx, session, URL, shodanRequest)
	if err != nil {
		sources.SendResult(ctx, results, sources.Result{Source: agent.Name(), Error: err})
		return nil
	}
	defer func() { _ = resp.Body.Close() }()

	shodanResponse := &ShodanResponse{}
	if err := json.NewDecoder(resp.Body).Decode(shodanResponse); err != nil {
		sources.SendResult(ctx, results, sources.Result{Source: agent.Name(), Error: err})
		return nil
	}

	// emit at most the rows still wanted from the last page
	matches := shodanResponse.Results
	if remaining > 0 && len(matches) > remaining {
		matches = matches[:remaining]
	}
	for _, shodanResult := range matches {
		result := shodanMatchToResult(agent.Name(), shodanResult)
		if !sources.SendResult(ctx, results, result) {
			return shodanResponse
		}
	}

	return shodanResponse
}

// shodanMatchToResult converts one match to a result. A field that is missing,
// null or of an unexpected type is skipped: a match is still worth reporting
// when its port or address is not a number or a string, and the type assertion
// used to panic on it.
func shodanMatchToResult(source string, match map[string]interface{}) sources.Result {
	result := sources.Result{Source: source}
	if port, ok := match["port"].(float64); ok {
		result.Port = int(port)
	}
	if ip, ok := match["ip_str"].(string); ok {
		result.IP = ip
	}
	if hostnames, ok := match["hostnames"].([]interface{}); ok {
		for _, hostname := range hostnames {
			result.Host = fmt.Sprint(hostname)
		}
	}
	raw, _ := json.Marshal(match)
	result.Raw = raw
	return result
}

type ShodanRequest struct {
	Query string
	Page  int
}
