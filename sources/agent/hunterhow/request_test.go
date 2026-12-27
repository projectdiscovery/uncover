package hunterhow

import (
	"net/url"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
)

func windowDays(t *testing.T, start, end string) int {
	t.Helper()
	from, err := time.Parse(time.DateOnly, start)
	require.NoError(t, err)
	to, err := time.Parse(time.DateOnly, end)
	require.NoError(t, err)
	return int(to.Sub(from).Hours() / 24)
}

// The window covers a year on every day, not only the days since January 1.
func TestSearchWindowCoversAYear(t *testing.T) {
	last := time.Date(2032, time.December, 31, 12, 0, 0, 0, time.UTC)
	for now := time.Date(2025, time.January, 1, 12, 0, 0, 0, time.UTC); !now.After(last); now = now.AddDate(0, 0, 1) {
		start, end := searchWindow(now)
		require.Equal(t, now.Format(time.DateOnly), end)
		require.Contains(t, []int{364, 365}, windowDays(t, start, end), "window on %s", end)
	}
}

// Midnight on 2027-09-05 doesn't exist in Santiago, the clocks skip that hour.
func TestSearchWindowIgnoresClockChanges(t *testing.T) {
	santiago, err := time.LoadLocation("America/Santiago")
	require.NoError(t, err)

	start, end := searchWindow(time.Date(2028, time.September, 4, 0, 30, 0, 0, santiago))
	require.Equal(t, "2027-09-05", start)
	require.Equal(t, "2028-09-04", end)
}

func TestBuildURLSearchesAYear(t *testing.T) {
	u, err := url.Parse((&Request{Query: "x", Page: 1, PageSize: Size}).buildURL("k"))
	require.NoError(t, err)
	require.Contains(t, []int{364, 365}, windowDays(t, u.Query().Get("start_time"), u.Query().Get("end_time")))
}
