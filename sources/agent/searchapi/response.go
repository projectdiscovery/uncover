package searchapi

import "encoding/json"

// Response is the body of GET /api/v1/search. Organic results are kept raw so
// that each result can carry its own JSON.
type Response struct {
	OrganicResults []json.RawMessage `json:"organic_results"`
	Error          string            `json:"error"`
}

type OrganicResult struct {
	Link   string `json:"link"`
	Domain string `json:"domain"`
}
