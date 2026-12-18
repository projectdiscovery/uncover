package modat

import "encoding/json"

// ServiceSearchResponse is the 200 response of POST /service/search/v1.
// Page items are kept raw so that each result can carry its own JSON.
type ServiceSearchResponse struct {
	PageNr       int               `json:"page_nr"`
	TotalPages   int               `json:"total_pages"`
	TotalRecords int               `json:"total_records"`
	Page         []json.RawMessage `json:"page"`
}

// ServiceResult is one item of ServiceSearchResponse.Page: one service (ip, port).
type ServiceResult struct {
	IP      string   `json:"ip"`
	Service Service  `json:"service"`
	FQDNs   []string `json:"fqdns"`
	RDNS    []string `json:"rdns"`
}

type Service struct {
	Port      int    `json:"port"`
	Protocol  string `json:"protocol"`
	Transport string `json:"transport"`
}

// InvalidQueryResponse is the 422 body for a query the API rejects.
type InvalidQueryResponse struct {
	Errors []string `json:"errors"`
}

// ValidationErrorResponse is the 422 body for an invalid request body.
type ValidationErrorResponse struct {
	Detail []struct {
		Msg string `json:"msg"`
	} `json:"detail"`
}
