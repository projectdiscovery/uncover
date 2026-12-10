package quake

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"

	"github.com/projectdiscovery/uncover/sources"
	"github.com/projectdiscovery/utils/errkit"
)

const (
	URL  = "https://quake.360.net/api/v3/search/quake_service"
	Size = 100
)

type Agent struct{}

func (agent *Agent) Name() string {
	return "quake"
}

func (agent *Agent) Query(ctx context.Context, session *sources.Session, query *sources.Query) (chan sources.Result, error) {
	if session.Keys.QuakeToken == "" {
		return nil, errors.New("empty quake keys")
	}

	results := make(chan sources.Result)

	go func() {
		defer close(results)

		numberOfResults := 0

		for {
			if ctx.Err() != nil {
				return
			}
			quakeRequest := &Request{
				Query:       query.Query,
				Size:        Size,
				Start:       numberOfResults,
				IgnoreCache: true,
				Include:     []string{"ip", "port", "hostname"},
			}
			quakeResponse := agent.query(ctx, URL, session, quakeRequest, results, query.Limit-numberOfResults)
			if quakeResponse == nil {
				break
			}

			numberOfResults += len(quakeResponse.Data)

			if sources.LimitReached(query.Limit, numberOfResults) || len(quakeResponse.Data) == 0 {
				break
			}

			if quakeResponse.Meta.Pagination.Count > 0 && numberOfResults >= quakeResponse.Meta.Pagination.Total {
				break
			}
		}
	}()

	return results, nil
}

func (agent *Agent) query(ctx context.Context, URL string, session *sources.Session, quakeRequest *Request, results chan sources.Result, remaining int) *Response {
	resp, err := agent.queryURL(ctx, session, URL, quakeRequest)
	if err != nil {
		sources.SendResult(ctx, results, sources.Result{Source: agent.Name(), Error: err})
		return nil
	}
	defer func() { _ = resp.Body.Close() }()

	quakeResponse := &Response{}
	respdata, err := io.ReadAll(resp.Body)
	if err != nil {
		sources.SendResult(ctx, results, sources.Result{Source: agent.Name(), Error: fmt.Errorf("%v: %v", err, string(respdata))})
		return nil
	}
	if err := json.NewDecoder(bytes.NewReader(respdata)).Decode(quakeResponse); err != nil {
		errx := errkit.FromError(err)
		var errMap map[string]interface{}
		if err := json.NewDecoder(bytes.NewReader(respdata)).Decode(&errMap); err == nil {
			errx.Msgf("failed to decode quake response: %v", errMap)
		} else {
			errx.Msgf("failed to decode quake response: %s", string(respdata))
		}
		sources.SendResult(ctx, results, sources.Result{Source: agent.Name(), Error: errx})
		return nil
	}

	// emit at most the rows still wanted from the last page
	rows := quakeResponse.Data
	if remaining > 0 && len(rows) > remaining {
		rows = rows[:remaining]
	}
	for _, quakeResult := range rows {
		result := sources.Result{Source: agent.Name()}
		result.IP = quakeResult.IP
		result.Port = quakeResult.Port
		result.Host = quakeResult.Hostname
		raw, _ := json.Marshal(quakeResult)
		result.Raw = raw
		if !sources.SendResult(ctx, results, result) {
			return quakeResponse
		}
	}

	return quakeResponse
}

func (agent *Agent) queryURL(ctx context.Context, session *sources.Session, URL string, quakeRequest *Request) (*http.Response, error) {
	body, err := json.Marshal(quakeRequest)
	if err != nil {
		return nil, err
	}

	request, err := sources.NewHTTPRequest(
		ctx,
		http.MethodPost,
		URL,
		bytes.NewReader(body),
	)
	if err != nil {
		return nil, err
	}

	request.Header.Set("Content-Type", "application/json")
	request.Header.Set("X-QuakeToken", session.Keys.QuakeToken)
	return session.Do(request, agent.Name())
}
