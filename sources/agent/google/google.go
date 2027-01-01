package google

import (
	"compress/gzip"
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/url"

	"github.com/projectdiscovery/uncover/sources"
)

const (
	baseURL = "https://www.googleapis.com/customsearch/v1?key=%s&cx=%s&q=%s&start=%d&num=%d"
	// the Custom Search JSON API returns at most the first 100 results of a query
	maxResults = 100
)

type Agent struct{}

func (agent *Agent) Name() string {
	return "google"
}

func (agent *Agent) Query(ctx context.Context, session *sources.Session, query *sources.Query) (chan sources.Result, error) {

	if session.Keys.GoogleKey == "" || session.Keys.GoogleCX == "" {
		return nil, errors.New("empty google keys")
	}

	results := make(chan sources.Result)

	go func() {
		defer close(results)

		numberOfResults := 0

		escapedQuery := url.QueryEscape(query.Query)

		limit := query.Limit
		if limit <= 0 || limit > maxResults {
			limit = maxResults
		}

		for {
			if ctx.Err() != nil {
				return
			}
			googleRequest := &Request{
				SearchTerms: escapedQuery,
				// ask only for the results still wanted on the last page
				Count:      min(10, limit-numberOfResults),
				StartIndex: numberOfResults + 1,
			}

			if numberOfResults >= limit {
				break
			}

			queryResult := agent.query(ctx, session, googleRequest, results)
			if queryResult == nil {
				break
			}

			if len(queryResult) == 0 {
				break
			}

			numberOfResults += len(queryResult)
		}
	}()

	return results, nil
}

func (agent *Agent) query(ctx context.Context, session *sources.Session, googleRequest *Request, results chan sources.Result) []string {

	resp, err := agent.queryURL(ctx, session, googleRequest)
	if err != nil {
		sources.SendResult(ctx, results, sources.Result{Source: agent.Name(), Error: err})
		return nil
	}
	defer func() { _ = resp.Body.Close() }()

	var apiResponse Response
	if resp.Header.Get("Content-Encoding") == "gzip" {
		gzipReader, errGzip := gzip.NewReader(resp.Body)
		if errGzip != nil {
			sources.SendResult(ctx, results, sources.Result{Source: agent.Name(), Error: errGzip})
			return nil
		}
		defer func() {
			_ = gzipReader.Close()
		}()

		if errDecode := json.NewDecoder(gzipReader).Decode(&apiResponse); errDecode != nil {
			sources.SendResult(ctx, results, sources.Result{Source: agent.Name(), Error: errDecode})
			return nil
		}
	} else {
		if errDecode := json.NewDecoder(resp.Body).Decode(&apiResponse); errDecode != nil {
			sources.SendResult(ctx, results, sources.Result{Source: agent.Name(), Error: errDecode})
			return nil
		}
	}

	var lines []string
	if len(apiResponse.Items) > 0 {
		for _, googleResult := range apiResponse.Items {
			result := sources.Result{Source: agent.Name()}
			result.Url = googleResult.Link
			result.Host = agent.parseLink(googleResult.Link)
			result.IP = googleResult.Link
			raw, _ := json.Marshal(googleResult)
			result.Raw = raw
			if !sources.SendResult(ctx, results, result) {
				return lines
			}
			lines = append(lines, googleResult.Link)
		}
	}

	return lines
}

func (agent *Agent) queryURL(ctx context.Context, session *sources.Session, googleRequest *Request) (*http.Response, error) {

	googleURL := googleRequest.buildURL(session.Keys.GoogleKey, session.Keys.GoogleCX)
	request, err := sources.NewHTTPRequest(ctx, http.MethodGet, googleURL, nil)
	if err != nil {
		return nil, err
	}

	request.Header.Set("Accept-Encoding", "gzip")
	return session.Do(request, agent.Name())
}

func (agent *Agent) parseLink(link string) string {
	u, err := url.Parse(link)
	if err != nil {
		return ""
	}
	return u.Hostname()
}
