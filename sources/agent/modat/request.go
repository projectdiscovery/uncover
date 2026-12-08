package modat

// SearchRequest is the body of POST /service/search/v1.
type SearchRequest struct {
	Query    string `json:"query"`
	Page     int    `json:"page"`
	PageSize int    `json:"page_size"`
}
