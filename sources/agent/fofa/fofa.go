package fofa

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strconv"
	"strings"

	"github.com/projectdiscovery/gologger"
	"github.com/projectdiscovery/uncover/sources"
)

const (
	URL = "https://fofa.info/api/v1/search/all?key=%s&qbase64=%s&fields=%s&page=%d&size=%d&full=%t"
)

var (
	Size   = 100
	Fields = "ip,port,host"
	Full   = false
)

type Agent struct{}

func (agent *Agent) Name() string {
	return "fofa"
}

func (agent *Agent) Query(ctx context.Context, session *sources.Session, query *sources.Query) (chan sources.Result, error) {
	if session.Keys.FofaEmail == "" || session.Keys.FofaKey == "" {
		return nil, errors.New("empty fofa keys")
	}

	results := make(chan sources.Result)

	go func() {
		defer close(results)

		var emittedResults, fetchedResults int
		page := 1
		for {
			if ctx.Err() != nil {
				return
			}
			fofaRequest := &FofaRequest{
				Query:  query.Query,
				Fields: Fields,
				Size:   Size,
				Page:   page,
				Full:   Full,
			}
			fofaResponse, emitted := agent.query(ctx, URL, session, fofaRequest, results, query.Limit-emittedResults)
			if fofaResponse == nil {
				break
			}
			emittedResults += emitted
			fetchedResults += len(fofaResponse.Results)
			page++
			size := fofaResponse.Size
			if size == 0 || (query.Limit > 0 && emittedResults >= query.Limit) || len(fofaResponse.Results) == 0 || fetchedResults >= size {
				break
			}
		}
	}()

	return results, nil
}

func (agent *Agent) queryURL(ctx context.Context, session *sources.Session, URL string, fofaRequest *FofaRequest) (*http.Response, error) {
	// url-escape the standard base64 encoded query: its alphabet contains
	// '+' (and '/' for non-ASCII input), which a server decodes as a space
	// when it appears unescaped in a query string
	base64Query := url.QueryEscape(base64.StdEncoding.EncodeToString([]byte(fofaRequest.Query)))
	fofaURL := fmt.Sprintf(URL, session.Keys.FofaKey, base64Query, Fields, fofaRequest.Page, fofaRequest.Size, fofaRequest.Full)
	request, err := sources.NewHTTPRequest(ctx, http.MethodGet, fofaURL, nil)
	if err != nil {
		return nil, err
	}
	request.Header.Set("Accept", "application/json")
	return session.Do(request, agent.Name())
}

func (agent *Agent) query(ctx context.Context, URL string, session *sources.Session, fofaRequest *FofaRequest, results chan sources.Result, limit int) (*FofaResponse, int) {
	resp, err := agent.queryURL(ctx, session, URL, fofaRequest)
	if err != nil {
		sources.SendResult(ctx, results, sources.Result{Source: agent.Name(), Error: err})
		return nil, 0
	}
	defer func(Body io.ReadCloser) {
		if bodyCloseErr := Body.Close(); bodyCloseErr != nil {
			gologger.Info().Msgf("response body close error : %v", bodyCloseErr)
		}
	}(resp.Body)

	fofaResponse := &FofaResponse{}
	if err := json.NewDecoder(resp.Body).Decode(fofaResponse); err != nil {
		sources.SendResult(ctx, results, sources.Result{Source: agent.Name(), Error: err})
		return nil, 0
	}
	if fofaResponse.Error {
		sources.SendResult(ctx, results, sources.Result{Source: agent.Name(), Error: fmt.Errorf("%s", fofaResponse.ErrMsg)})
		return nil, 0
	}

	fieldCount := len(strings.Split(fofaRequest.Fields, ","))
	// the code below always reads the ip, port and host columns
	if fieldCount < 3 {
		fieldCount = 3
	}
	emitted := 0
	for _, fofaResult := range fofaResponse.Results {
		if limit > 0 && emitted >= limit {
			break
		}
		// skip rows with fewer fields than requested instead of panicking
		if len(fofaResult) < fieldCount {
			continue
		}
		result := sources.Result{Source: agent.Name()}
		result.IP = fofaResult[0]
		result.Port, _ = strconv.Atoi(fofaResult[1])
		result.Host = fofaResult[2]
		raw, _ := json.Marshal(fofaResult)
		result.Raw = raw
		if !sources.SendResult(ctx, results, result) {
			return fofaResponse, emitted
		}
		emitted++
	}
	return fofaResponse, emitted
}

type FofaRequest struct {
	Query  string
	Fields string
	Page   int
	Size   int
	Full   bool
}
