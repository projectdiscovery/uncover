package onyphe

import "encoding/json"

type OnypheResponse struct {
	Error    int      `json:"error"`
	Results  []Result `json:"results"`
	Page     string   `json:"page"`
	PageSize int      `json:"page_size"`
	Total    int      `json:"total"`
}

type Result struct {
	IP   string `json:"ip"`
	Port int    `json:"port"`

	// Raw is the whole result as the API sent it, for the raw output
	Raw json.RawMessage `json:"-"`
}

// UnmarshalJSON decodes the fields of a result and keeps its JSON in Raw.
func (r *Result) UnmarshalJSON(data []byte) error {
	type fields Result
	if err := json.Unmarshal(data, (*fields)(r)); err != nil {
		return err
	}
	r.Raw = append(json.RawMessage(nil), data...)
	return nil
}
