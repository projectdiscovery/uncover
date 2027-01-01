// Package searchapi queries Google web search through the SearchApi API.
package searchapi

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"regexp"
	"strings"

	"github.com/projectdiscovery/uncover/sources"
)

const (
	searchPath = "/api/v1/search"

	// maxPages bounds a query without a limit: every page is one API request
	maxPages = 50
	// maxPagesExcludingSite is the last page the API serves for a query that
	// excludes a site
	maxPagesExcludingSite = 3
)

// baseURL is a variable so that tests can point the agent at a local server.
var baseURL = "https://www.searchapi.io"

// excludesSite matches a -site: or -website: operator in a query.
var excludesSite = regexp.MustCompile(`(?i)(^|[\s(])-(web)?site:`)

type Agent struct{}

func (agent *Agent) Name() string {
	return "searchapi"
}

func (agent *Agent) Query(ctx context.Context, session *sources.Session, query *sources.Query) (chan sources.Result, error) {
	if session.Keys.SearchApiKey == "" {
		return nil, errors.New("empty SearchApi API key, set searchapi in the provider config or SEARCHAPI_API_KEY")
	}

	results := make(chan sources.Result)

	go func() {
		defer close(results)

		lastPage := maxPages
		if excludesSite.MatchString(query.Query) {
			lastPage = maxPagesExcludingSite
		}
		sent := 0

		for page := 1; page <= lastPage; page++ {
			if ctx.Err() != nil {
				return
			}
			request := &Request{Query: query.Query, Page: page}
			rows, err := agent.search(ctx, session, request)
			if err != nil {
				sources.SendResult(ctx, results, sources.Result{Source: agent.Name(), Error: err})
				return
			}
			if len(rows) == 0 {
				return
			}

			for _, raw := range rows {
				result, ok, err := toResult(agent.Name(), raw)
				if err != nil {
					sources.SendResult(ctx, results, sources.Result{Source: agent.Name(), Error: err})
					continue
				}
				if !ok {
					continue
				}
				if !sources.SendResult(ctx, results, result) {
					return
				}
				sent++
				if sources.LimitReached(query.Limit, sent) {
					return
				}
			}
		}
	}()

	return results, nil
}

// toResult converts one organic result. It returns false for a row that does
// not tell which host it is about.
func toResult(source string, raw json.RawMessage) (sources.Result, bool, error) {
	var item OrganicResult
	if err := json.Unmarshal(raw, &item); err != nil {
		return sources.Result{}, false, fmt.Errorf("invalid result: %w", err)
	}
	host := hostOf(item)
	if host == "" {
		return sources.Result{}, false, nil
	}
	rawResult, err := withoutImages(raw)
	if err != nil {
		return sources.Result{}, false, fmt.Errorf("invalid result: %w", err)
	}
	return sources.Result{Source: source, Host: host, Url: item.Link, Raw: rawResult}, true, nil
}

// hostOf returns the host of a result. Google hides the address of many
// results behind a google.com/goto redirect. Reporting the host of that link
// would list google.com as a finding, so the domain field is used instead.
func hostOf(item OrganicResult) string {
	link, err := url.Parse(item.Link)
	if err != nil {
		return ""
	}
	if isGoogleRedirect(link) {
		return item.Domain
	}
	return link.Hostname()
}

func isGoogleRedirect(link *url.URL) bool {
	host := strings.ToLower(link.Hostname())
	return (host == "google.com" || host == "www.google.com") && link.Path == "/goto"
}

// withoutImages returns a result without its inline base64 images, such as
// favicon and thumbnail, which can be larger than the rest of the result.
func withoutImages(raw json.RawMessage) ([]byte, error) {
	var value any
	if err := json.Unmarshal(raw, &value); err != nil {
		return nil, err
	}
	return json.Marshal(dropImages(value))
}

func dropImages(value any) any {
	switch typed := value.(type) {
	case map[string]any:
		for name, child := range typed {
			if isInlineImage(child) {
				delete(typed, name)
				continue
			}
			typed[name] = dropImages(child)
		}
		return typed
	case []any:
		kept := make([]any, 0, len(typed))
		for _, child := range typed {
			if !isInlineImage(child) {
				kept = append(kept, dropImages(child))
			}
		}
		return kept
	default:
		return value
	}
}

func isInlineImage(value any) bool {
	text, ok := value.(string)
	return ok && strings.HasPrefix(text, "data:image")
}

// search returns the organic results of one page, none when Google found nothing.
func (agent *Agent) search(ctx context.Context, session *sources.Session, searchRequest *Request) ([]json.RawMessage, error) {
	statusCode, body, err := agent.get(ctx, session, searchRequest.buildURL())
	if err != nil {
		return nil, err
	}
	if statusCode != http.StatusOK {
		return nil, apiError(statusCode, body)
	}

	var response Response
	if err := json.Unmarshal(body, &response); err != nil {
		return nil, fmt.Errorf("invalid response: %w", err)
	}
	// A search that finds nothing is a 200 with an error message. Any other
	// error in a 200 is a failed search.
	if response.Error != "" && !strings.Contains(response.Error, "return any results") {
		return nil, fmt.Errorf("search failed: %s", shorten(response.Error))
	}
	return response.OrganicResults, nil
}

// get sends one search request. It bypasses session.Do, which drains the body
// of a non-200 response: that body tells a bad key from a used-up quota.
func (agent *Agent) get(ctx context.Context, session *sources.Session, searchURL string) (int, []byte, error) {
	request, err := sources.NewHTTPRequest(ctx, http.MethodGet, searchURL, nil)
	if err != nil {
		return 0, nil, err
	}
	request.Header.Set("Accept", "application/json")
	request.Header.Set("Authorization", "Bearer "+session.Keys.SearchApiKey)

	if err := session.RateLimits.Take(agent.Name()); err != nil {
		return 0, nil, err
	}
	request.Close = true
	resp, err := session.Client.Do(request)
	if err != nil {
		return 0, nil, err
	}
	defer func() {
		_ = resp.Body.Close()
	}()

	body, err := io.ReadAll(resp.Body)
	if err != nil {
		return 0, nil, err
	}
	return resp.StatusCode, body, nil
}

// apiError builds an error from a non-200 response, with the API's own message when there is one.
func apiError(statusCode int, body []byte) error {
	message := fmt.Sprintf("unexpected status code %d", statusCode)
	switch statusCode {
	case http.StatusUnauthorized:
		message = "API key rejected (401), check searchapi in the provider config or SEARCHAPI_API_KEY"
	case http.StatusTooManyRequests:
		message = "rate limit or search quota exceeded (429)"
	}
	var response Response
	if err := json.Unmarshal(body, &response); err == nil && response.Error != "" {
		message += ": " + shorten(response.Error)
	}
	return errors.New(message)
}

func shorten(text string) string {
	if runes := []rune(text); len(runes) > 200 {
		return string(runes[:200]) + "..."
	}
	return text
}
