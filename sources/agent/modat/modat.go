package modat

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/projectdiscovery/uncover/sources"
)

const (
	searchPath = "/service/search/v1"

	// page_size bounds enforced by the API (a smaller value is rejected with a 422)
	minPageSize = 10
	maxPageSize = 100

	maxRateLimitRetries = 3
	defaultRetryAfter   = 3 * time.Second // the API rate-limits on a 3 s sliding window
	maxRetryAfter       = 30 * time.Second
)

// baseURL is a variable so that tests can point the agent at a local server.
var baseURL = "https://api.magnify.modat.io"

type Agent struct{}

func (agent *Agent) Name() string {
	return "modat"
}

func (agent *Agent) Query(ctx context.Context, session *sources.Session, query *sources.Query) (chan sources.Result, error) {
	if session.Keys.ModatKey == "" {
		return nil, errors.New("empty Modat API key")
	}

	results := make(chan sources.Result)

	go func() {
		defer close(results)

		// The page size must stay the same for every page of one query,
		// since the API computes the offset as (page-1)*page_size.
		pageSize := pageSizeFor(query.Limit)
		sent := 0

		for page := 1; ; page++ {
			if ctx.Err() != nil {
				return
			}
			request := &SearchRequest{Query: query.Query, Page: page, PageSize: pageSize}
			response, err := agent.search(ctx, session, request)
			if err != nil {
				sources.SendResult(ctx, results, sources.Result{Source: agent.Name(), Error: err})
				return
			}

			for _, raw := range response.Page {
				if query.Limit > 0 && sent >= query.Limit {
					return
				}
				var item ServiceResult
				if err := json.Unmarshal(raw, &item); err != nil {
					sources.SendResult(ctx, results, sources.Result{Source: agent.Name(), Error: err})
					continue
				}
				if !sources.SendResult(ctx, results, toResult(agent.Name(), item, raw)) {
					return
				}
				sent++
			}

			if len(response.Page) == 0 ||
				page >= response.TotalPages ||
				(query.Limit > 0 && sent >= query.Limit) {
				return
			}
		}
	}()

	return results, nil
}

// pageSizeFor returns the page size for a result limit (0 or less: no limit).
func pageSizeFor(limit int) int {
	switch {
	case limit <= 0 || limit >= maxPageSize:
		return maxPageSize
	case limit < minPageSize:
		return minPageSize
	default:
		return limit
	}
}

func toResult(source string, item ServiceResult, raw []byte) sources.Result {
	result := sources.Result{
		Source: source,
		IP:     item.IP,
		Port:   item.Service.Port,
		Raw:    raw,
	}
	if len(item.FQDNs) > 0 {
		result.Host = item.FQDNs[0]
	} else if len(item.RDNS) > 0 {
		result.Host = item.RDNS[0]
	}
	return result
}

func (agent *Agent) search(ctx context.Context, session *sources.Session, searchRequest *SearchRequest) (*ServiceSearchResponse, error) {
	body, err := json.Marshal(searchRequest)
	if err != nil {
		return nil, err
	}

	for attempt := 0; ; attempt++ {
		statusCode, header, respBody, err := agent.post(ctx, session, body)
		if err != nil {
			return nil, err
		}

		switch statusCode {
		case http.StatusOK:
			var response ServiceSearchResponse
			if err := json.Unmarshal(respBody, &response); err != nil {
				return nil, fmt.Errorf("invalid response: %w", err)
			}
			return &response, nil
		case http.StatusTooManyRequests:
			if attempt >= maxRateLimitRetries {
				return nil, errors.New("rate limit exceeded (429)")
			}
			select {
			case <-ctx.Done():
				return nil, ctx.Err()
			case <-time.After(retryAfter(header.Get("Retry-After"))):
			}
		default:
			return nil, apiError(statusCode, respBody)
		}
	}
}

// post sends one search request. It bypasses session.Do, which drains the body
// of a non-200 response: the 422 body tells the user what is wrong with the
// query, and a 429 has to be retried after Retry-After.
func (agent *Agent) post(ctx context.Context, session *sources.Session, body []byte) (int, http.Header, []byte, error) {
	request, err := sources.NewHTTPRequest(ctx, http.MethodPost, baseURL+searchPath, bytes.NewReader(body))
	if err != nil {
		return 0, nil, nil, err
	}
	request.Header.Set("Content-Type", "application/json")
	request.Header.Set("Accept", "application/json")
	request.Header.Set("Authorization", "Bearer "+session.Keys.ModatKey)

	if err := session.RateLimits.Take(agent.Name()); err != nil {
		return 0, nil, nil, err
	}
	request.Close = true
	resp, err := session.Client.Do(request)
	if err != nil {
		return 0, nil, nil, err
	}
	defer func() {
		_ = resp.Body.Close()
	}()

	respBody, err := io.ReadAll(resp.Body)
	if err != nil {
		return 0, nil, nil, err
	}
	return resp.StatusCode, resp.Header, respBody, nil
}

// retryAfter reads a Retry-After header given in seconds.
func retryAfter(value string) time.Duration {
	seconds, err := strconv.Atoi(strings.TrimSpace(value))
	if err != nil || seconds <= 0 {
		return defaultRetryAfter
	}
	return min(time.Duration(seconds)*time.Second, maxRetryAfter)
}

// apiError builds an error from a non-200 response, with the API's own message when there is one.
func apiError(statusCode int, body []byte) error {
	var invalidQuery InvalidQueryResponse
	if err := json.Unmarshal(body, &invalidQuery); err == nil && len(invalidQuery.Errors) > 0 {
		return fmt.Errorf("invalid query (%d): %s", statusCode, strings.Join(invalidQuery.Errors, "; "))
	}
	var validation ValidationErrorResponse
	if err := json.Unmarshal(body, &validation); err == nil && len(validation.Detail) > 0 {
		messages := make([]string, 0, len(validation.Detail))
		for _, detail := range validation.Detail {
			messages = append(messages, detail.Msg)
		}
		return fmt.Errorf("invalid request (%d): %s", statusCode, strings.Join(messages, "; "))
	}
	snippet := strings.TrimSpace(string(body))
	if len(snippet) > 200 {
		snippet = snippet[:200] + "..."
	}
	if snippet == "" {
		return fmt.Errorf("unexpected status code %d", statusCode)
	}
	return fmt.Errorf("unexpected status code %d: %s", statusCode, snippet)
}
