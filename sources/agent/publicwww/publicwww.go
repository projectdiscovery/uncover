package publicwww

import (
	"context"
	"encoding/csv"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"strings"

	"github.com/projectdiscovery/uncover/sources"
)

const baseEndpoint = "websites/"

// baseURL is a var so tests can point the agent at a local server
var baseURL = "https://publicwww.com/"

type Agent struct{}

func (agent *Agent) Name() string {
	return "publicwww"
}

func (agent *Agent) Query(ctx context.Context, session *sources.Session, query *sources.Query) (chan sources.Result, error) {
	if session.Keys.PublicwwwToken == "" {
		return nil, errors.New("empty publicwww keys")
	}

	results := make(chan sources.Result)

	go func() {
		defer close(results)

		if ctx.Err() != nil {
			return
		}
		publicwwwRequest := &Request{
			Query: query.Query,
		}

		// the export endpoint has no paging here: asking again returns the same
		// rows, which used to be emitted again until the count passed the limit
		agent.query(ctx, publicwwwRequest.buildURL(session.Keys.PublicwwwToken), session, results, query.Limit)
	}()

	return results, nil
}

func (agent *Agent) query(ctx context.Context, URL string, session *sources.Session, results chan sources.Result, limit int) []string {
	resp, err := agent.queryURL(ctx, session, URL)
	if err != nil {
		sources.SendResult(ctx, results, sources.Result{Source: agent.Name(), Error: err})
		return nil
	}
	defer func() { _ = resp.Body.Close() }()

	body, err := io.ReadAll(resp.Body)
	if err != nil {
		sources.SendResult(ctx, results, sources.Result{Source: agent.Name(), Error: err})
		return nil
	}
	content := string(body)
	reader := csv.NewReader(strings.NewReader(content))
	reader.Comma = ';'

	var lines []string
	for {
		if limit > 0 && len(lines) >= limit {
			return lines
		}
		record, err := reader.Read()
		if err != nil {
			if err == io.EOF {
				break
			}
			if !sources.SendResult(ctx, results, sources.Result{Source: agent.Name(), Error: err}) {
				return lines
			}
		}

		result := sources.Result{Source: agent.Name()}
		if len(record) > 0 {
			trimmedLine := strings.TrimRight(record[0], " \r\n\t")
			if trimmedLine != "" {
				hostname, err := sources.GetHostname(record[0])
				if err != nil {
					if !sources.SendResult(ctx, results, sources.Result{Source: agent.Name(), Error: err}) {
						return lines
					}
					continue
				}
				result.Host = hostname
				result.Url = record[0]
				raw, _ := json.Marshal(record)
				result.Raw = raw
				if !sources.SendResult(ctx, results, result) {
					return lines
				}
				lines = append(lines, trimmedLine)
			}
		}
	}

	return lines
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
	return session.Do(request, agent.Name())
}
