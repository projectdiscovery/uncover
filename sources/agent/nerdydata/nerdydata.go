package nerdydata

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"time"

	"github.com/projectdiscovery/uncover/sources"
)

type Agent struct{}

func (agent *Agent) Name() string {
	return "nerdydata"
}

func (agent *Agent) Query(ctx context.Context, session *sources.Session, query *sources.Query) (chan sources.Result, error) {
	if session.Keys.NerdyDataToken == "" {
		return nil, errors.New("empty NerdyData keys")
	}

	results := make(chan sources.Result)

	go func() {
		defer close(results)

		const maxRetries = 5
		const baseBackoff = 30 * time.Second
		const maxBackoff = 960 * time.Second
		numberOfResults := 0
		nextPage := ""
		seenCursors := make(map[string]struct{})

		for {
			if ctx.Err() != nil {
				return
			}
			nerdydataRequest := &Request{
				Query: query.Query,
				Page:  nextPage,
			}

			var resp *http.Response
			var err error
			for attempt := 0; attempt < maxRetries; attempt++ {
				resp, err = agent.queryURL(ctx, session, nerdydataRequest.buildURL(), session.Keys.NerdyDataToken)
				if err != nil {
					sources.SendResult(ctx, results, sources.Result{Source: agent.Name(), Error: err})
					return
				}
				if resp.StatusCode != http.StatusAccepted {
					break
				}
				// 202 = server-side timeout; back off and retry with same cursor
				_ = resp.Body.Close()
				backoff := baseBackoff * (1 << attempt)
				if backoff > maxBackoff {
					backoff = maxBackoff
				}
				select {
				case <-ctx.Done():
					return
				case <-time.After(backoff):
				}
			}
			if resp.StatusCode == http.StatusAccepted {
				_ = resp.Body.Close()
				sources.SendResult(ctx, results, sources.Result{
					Source: agent.Name(),
					Error:  fmt.Errorf("server returned 202 after %d retries", maxRetries),
				})
				return
			}

			if resp.StatusCode != http.StatusOK {
				body, _ := io.ReadAll(resp.Body)
				_ = resp.Body.Close()
				sources.SendResult(ctx, results, sources.Result{
					Source: agent.Name(),
					Error:  fmt.Errorf("unexpected status %d: %s", resp.StatusCode, body),
				})
				return
			}

			var apiResponse Response
			if err := json.NewDecoder(resp.Body).Decode(&apiResponse); err != nil {
				_ = resp.Body.Close()
				sources.SendResult(ctx, results, sources.Result{Source: agent.Name(), Error: err})
				return
			}
			_ = resp.Body.Close()

			if len(apiResponse.Sites) == 0 {
				break
			}

			for _, s := range apiResponse.Sites {
				if sources.LimitReached(query.Limit, numberOfResults) {
					return
				}
				result := sources.Result{Source: agent.Name()}
				result.Host = s.Domain
				if result.Host == "" {
					result.Host = s.URL
				}
				result.Url = s.URL
				raw, _ := json.Marshal(s)
				result.Raw = raw
				if !sources.SendResult(ctx, results, result) {
					return
				}
				numberOfResults++
			}

			if apiResponse.NextPage == "" {
				break
			}
			if _, seen := seenCursors[apiResponse.NextPage]; seen {
				break
			}
			seenCursors[apiResponse.NextPage] = struct{}{}
			nextPage = apiResponse.NextPage
		}
	}()

	return results, nil
}

func (agent *Agent) queryURL(ctx context.Context, session *sources.Session, URL string, token string) (*http.Response, error) {
	request, err := sources.NewHTTPRequest(ctx, http.MethodGet, URL, nil)
	if err != nil {
		return nil, err
	}
	request.Header.Set("api_key", token)
	request.Header.Set("x-uncover", "1")
	// Bypass session.Do (which errors on non-200) to handle 202 retry ourselves.
	if err := session.RateLimits.Take(agent.Name()); err != nil {
		return nil, err
	}
	request.Close = true
	return session.Client.Do(request)
}
