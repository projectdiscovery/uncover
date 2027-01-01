package odin

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"slices"

	"github.com/projectdiscovery/uncover/sources"
)

type Agent struct{}

var (
	OdinAPIURL = "https://api.odin.io/v1/hosts/search"
)

type OdinRequest struct {
	Limit int       `json:"limit"`
	Query string    `json:"query"`
	Start []float64 `json:"start,omitempty"`
}

func (agent *Agent) Name() string {
	return "odin"
}

func (agent *Agent) Query(ctx context.Context, session *sources.Session, query *sources.Query) (chan sources.Result, error) {
	if session.Keys.OdinToken == "" {
		return nil, errors.New("empty odin token")
	}

	results := make(chan sources.Result)

	go func() {
		defer close(results)

		totalEmitted := 0
		totalHosts := 0
		var startCursor []float64

		for {
			if ctx.Err() != nil {
				return
			}
			reqBody := OdinRequest{
				Limit: query.Limit,
				Query: query.Query,
			}
			if len(startCursor) == 2 {
				reqBody.Start = startCursor
			}
			// one host can carry many services, and each service is an
			// emitted result, so the page size alone cannot enforce the
			// limit; the emit loop below stops at it.
			emitted, odinResp := agent.query(ctx, session, &reqBody, results, query.Limit-totalEmitted)
			totalEmitted += emitted
			if odinResp == nil {
				break
			}

			countData := len(odinResp.Data)
			totalHosts += countData
			if countData == 0 {
				break
			}
			nextCursor := odinResp.Pagination.Last
			// Pagination.Total counts hosts, so the host count ends
			// pagination; the emitted-result count enforces the limit.
			if sources.LimitReached(query.Limit, totalEmitted) || totalHosts >= odinResp.Pagination.Total {
				break
			}
			// Stop when the API omits, truncates, or repeats the cursor instead of
			// re-fetching the same page until Pagination.Total is reached.
			if len(nextCursor) != 2 || slices.Equal(startCursor, nextCursor) {
				break
			}
			startCursor = nextCursor
		}
	}()

	return results, nil
}

// query fetches one page and emits one result per service, stopping after
// remainingLimit results (no cap when remainingLimit <= 0). It returns how
// many results were emitted, and the page, unless the page could not be read.
func (agent *Agent) query(ctx context.Context, session *sources.Session, odinReq *OdinRequest, results chan sources.Result, remainingLimit int) (int, *OdinResponse) {
	reqBody, err := json.Marshal(odinReq)
	if err != nil {
		sources.SendResult(ctx, results, sources.Result{Source: agent.Name(), Error: fmt.Errorf("failed to marshal request: %v", err)})
		return 0, nil
	}

	httpReq, err := sources.NewHTTPRequest(ctx, http.MethodPost, OdinAPIURL, bytes.NewReader(reqBody))
	if err != nil {
		sources.SendResult(ctx, results, sources.Result{Source: agent.Name(), Error: err})
		return 0, nil
	}

	httpReq.Header.Set("X-API-Key", session.Keys.OdinToken)
	httpReq.Header.Set("Content-Type", "application/json")

	resp, err := session.Do(httpReq, agent.Name())
	if err != nil {
		sources.SendResult(ctx, results, sources.Result{Source: agent.Name(), Error: err})
		return 0, nil
	}
	defer func() {
		_ = resp.Body.Close()
	}()

	var odinResp OdinResponse
	if err := json.NewDecoder(resp.Body).Decode(&odinResp); err != nil {
		sources.SendResult(ctx, results, sources.Result{Source: agent.Name(), Error: fmt.Errorf("failed to decode odin response: %v", err)})
		return 0, nil
	}

	emitted := 0
	for _, host := range odinResp.Data {
		for _, svc := range host.Services {
			if remainingLimit > 0 && emitted >= remainingLimit {
				return emitted, &odinResp
			}
			result := sources.Result{
				Source: agent.Name(),
				IP:     host.IP,
				Port:   svc.Port,
			}
			rawBytes, _ := json.Marshal(host)
			result.Raw = rawBytes

			if !sources.SendResult(ctx, results, result) {
				return emitted, &odinResp
			}
			emitted++
		}
	}

	return emitted, &odinResp
}
