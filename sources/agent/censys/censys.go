package censys

import (
	"context"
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

type Agent struct{}

func (agent *Agent) Name() string {
	return "censys"
}

func (agent *Agent) Query(ctx context.Context, session *sources.Session, query *sources.Query) (chan sources.Result, error) {
	if session.Keys.CensysToken == "" || session.Keys.CensysOrgId == "" {
		return nil, errors.New("empty censys keys")
	}

	s := censyssdkgo.New(
		censyssdkgo.WithOrganizationID(session.Keys.CensysOrgId),
		censyssdkgo.WithSecurity(session.Keys.CensysToken),
		censyssdkgo.WithClient(
			session.Client.HTTPClient,
		),
	)

	results := make(chan sources.Result)

	go func() {
		defer close(results)

		var numberOfResults int
		nextCursor := ""
		for {
			if ctx.Err() != nil {
				return
			}
			censysRequest := &CensysRequest{
				Query:   query.Query,
				PerPage: MaxPerPage,
				Cursor:  nextCursor,
			}
			censysResponse, emitted := agent.query(ctx, s, censysRequest, results, query.Limit-numberOfResults)
			if censysResponse == nil {
				break
			}
			result := censysResponse.ResponseEnvelopeSearchQueryResponse.Result
			if result == nil {
				// a 200 response can still carry a null result: nothing to page
				break
			}

			numberOfResults += emitted
			nextCursor = result.NextPageToken

			if nextCursor == "" || numberOfResults >= query.Limit || len(result.Hits) == 0 {
				break
			}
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

func (agent *Agent) query(ctx context.Context, s *censyssdkgo.SDK, censysRequest *CensysRequest, results chan sources.Result, limit int) (*operations.V3GlobaldataSearchQueryResponse, int) {
	resp, err := agent.queryURL(ctx, s, censysRequest)
	if err != nil {
		sources.SendResult(ctx, results, sources.Result{Source: agent.Name(), Error: err})
		return nil, 0
	}

	emitted := 0
	if result := resp.ResponseEnvelopeSearchQueryResponse.Result; result != nil {
		for _, censysResult := range result.Hits {
			// a hit can be a host or a certificate, whose webproperty_v1
			// field is absent: skip those instead of panicking
			if censysResult.WebpropertyV1 == nil {
				continue
			}
			for _, host := range censysResult.WebpropertyV1.Resource.Endpoints {
				if limit > 0 && emitted >= limit {
					return resp, emitted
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
					return resp, emitted
				}
				emitted++
			}
		}
	}

	return resp, emitted
}

type CensysRequest struct {
	Query   string
	PerPage int
	Cursor  string
}
