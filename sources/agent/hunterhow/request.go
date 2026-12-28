package hunterhow

import (
	"encoding/base64"
	"net/url"
	"strconv"
	"time"
)

type Request struct {
	Query    string `json:"query"`
	Page     int    `json:"page"`
	PageSize int    `json:"page_size"`
}

func (r *Request) buildURL(key string) string {
	startTimeStr, endTimeStr := searchWindow(time.Now())

	queryStr := baseURL +
		baseEndpoint + "?api-key=" + key +
		"&query=" + url.QueryEscape(base64.StdEncoding.EncodeToString([]byte(r.Query))) +
		"&start_time=" + startTimeStr +
		"&end_time=" + endTimeStr +
		"&page_size=" + strconv.Itoa(r.PageSize) +
		"&page=" + strconv.Itoa(r.Page)

	return queryStr
}

// searchWindow returns the start and end date of a search, which covers the
// year up to now. Both are required by the API. The extra day keeps the range
// as long as a calendar year, January 1 to December 31. The dates are computed
// in UTC, where no clock change can move them.
func searchWindow(now time.Time) (string, string) {
	year, month, day := now.Date()
	today := time.Date(year, month, day, 0, 0, 0, 0, time.UTC)
	return today.AddDate(-1, 0, 1).Format(time.DateOnly), today.Format(time.DateOnly)
}
