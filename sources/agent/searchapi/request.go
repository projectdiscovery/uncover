package searchapi

import (
	"net/url"
	"strconv"
)

// Request is one page of a Google search.
type Request struct {
	Query string
	Page  int
}

func (request *Request) buildURL() string {
	query := url.Values{}
	query.Set("engine", "google")
	query.Set("q", request.Query)
	query.Set("page", strconv.Itoa(request.Page))
	return baseURL + searchPath + "?" + query.Encode()
}
