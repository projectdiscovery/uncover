package censys

import (
	"context"
	"fmt"
	"encoding/json"

	"errors"

	censyssdkgo "github.com/censys/censys-sdk-go"
	"github.com/censys/censys-sdk-go/models/components"
	"github.com/censys/censys-sdk-go/models/operations"
	"github.com/projectdiscovery/uncover/sources"
)

const (
	MaxPerPage = 100
)

// ServerURL overrides the censys API endpoint; empty keeps the SDK default.
// It exists so tests can point the agent at a local server.
var ServerURL string

type Agent struct{}

func (agent *Agent) Name() string {
	return "censys"
}

func (agent *Agent) Query(ctx context.Context, session *sources.Session, query *sources.Query) (chan sources.Result, error) {
	if session.Keys.CensysToken == "" || session.Keys.CensysOrgId == "" {
		return nil, errors.New("empty censys keys")
	}

	sdkOptions := []censyssdkgo.SDKOption{
		censyssdkgo.WithOrganizationID(session.Keys.CensysOrgId),
		censyssdkgo.WithSecurity(session.Keys.CensysToken),
		censyssdkgo.WithClient(
			session.Client.HTTPClient,
		),
	}
	if ServerURL != "" {
		sdkOptions = append(sdkOptions, censyssdkgo.WithServerURL(ServerURL))
	}
	s := censyssdkgo.New(sdkOptions...)

	results := make(chan sources.Result)

	go func() {
		defer close(results)

		numberOfResults := 0
		nextCursor := ""
		seenCursors := make(map[string]struct{})
		for {
			if ctx.Err() != nil {
				return
			}
			censysRequest := &CensysRequest{
				Query:   query.Query,
				PerPage: MaxPerPage,
				Cursor:  nextCursor,
			}
			// one hit carries many endpoints, and each endpoint is an
			// emitted result, so the hit count cannot enforce the limit;
			// the emit loop stops at it.
			emitted, censysResponse := agent.query(ctx, s, censysRequest, results, query.Limit-numberOfResults)
			numberOfResults += emitted
			if censysResponse == nil {
				break
			}
			result := censysResponse.ResponseEnvelopeSearchQueryResponse.Result
			if result == nil || result.NextPageToken == "" || len(result.Hits) == 0 {
				break
			}
			// without a limit, stop after the first page instead of paging
			// through the whole result set.
			if query.Limit <= 0 || numberOfResults >= query.Limit {
				break
			}
			if _, dup := seenCursors[result.NextPageToken]; dup {
				sources.SendResult(ctx, results, sources.Result{Source: agent.Name(), Error: fmt.Errorf("censys pagination repeated next_page_token")})
				break
			}
			seenCursors[result.NextPageToken] = struct{}{}
			nextCursor = result.NextPageToken
		}
	}()

	return results, nil
}

func (agent *Agent) queryURL(ctx context.Context, s *censyssdkgo.SDK, censysRequest *CensysRequest) (*operations.V3GlobaldataSearchQueryResponse, error) {
	return s.GlobalData.Search(ctx, operations.V3GlobaldataSearchQueryRequest{
		SearchQueryInputBody: components.SearchQueryInputBody{
			PageSize:  censyssdkgo.Int64(int64(censysRequest.PerPage)),
			Query:     censysRequest.Query,
			PageToken: &censysRequest.Cursor,
		},
	})
}

// query fetches one page and emits one result per endpoint, stopping after
// remainingLimit results (no cap when remainingLimit <= 0). It returns how
// many results were emitted, and the page, unless the page could not be read.
func (agent *Agent) query(ctx context.Context, s *censyssdkgo.SDK, censysRequest *CensysRequest, results chan sources.Result, remainingLimit int) (int, *operations.V3GlobaldataSearchQueryResponse) {
	resp, err := agent.queryURL(ctx, s, censysRequest)
	if err != nil {
		sources.SendResult(ctx, results, sources.Result{Source: agent.Name(), Error: err})
		return 0, nil
	}

	emitted := 0
	if result := resp.ResponseEnvelopeSearchQueryResponse.Result; result != nil {
		for _, censysResult := range result.Hits {
			// a query can match other asset types (hosts, certificates);
			// those hits carry no web property endpoints.
			if censysResult.WebpropertyV1 == nil {
				continue
			}
			for _, host := range censysResult.WebpropertyV1.Resource.Endpoints {
				if remainingLimit > 0 && emitted >= remainingLimit {
					return emitted, resp
				}
				out := sources.Result{Source: agent.Name()}
				if host.IP != nil {
					out.IP = *host.IP
				}
				if host.Hostname != nil {
					out.Host = *host.Hostname
				}
				if host.Port != nil {
					out.Port = *host.Port
				}
				if host.HTTP != nil && host.HTTP.URI != nil {
					out.Url = *host.HTTP.URI
				}
				raw, _ := json.Marshal(host)
				out.Raw = raw
				if !sources.SendResult(ctx, results, out) {
					return emitted, resp
				}
				emitted++
			}
		}
	}

	return emitted, resp
}

type CensysRequest struct {
	Query   string
	PerPage int
	Cursor  string
}
