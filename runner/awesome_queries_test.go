package runner

import (
	"slices"
	"strings"
	"testing"
)

// The collection still has queries for google, whose agent was removed. They
// must not reach the other engines.
func TestAwesomeSearchQueriesSkipUnsupportedEngines(t *testing.T) {
	tests := []struct {
		name    string
		engines []string
	}{
		{"jira", []string{"shodan", "fofa"}}, // shodan, fofa and google
		{"sonicos", nil},                     // google only
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			options := &Options{}
			if err := options.useAwesomeSearchQueries([]string{tt.name}); err != nil {
				t.Fatal(err)
			}
			if !slices.Equal(options.Engine, tt.engines) {
				t.Errorf("engines = %v, want %v", options.Engine, tt.engines)
			}
			if (len(options.Query) == 0) != (tt.engines == nil) {
				t.Errorf("queries = %q", options.Query)
			}
			for _, query := range options.Query {
				if strings.Contains(query, "intitle:") || strings.Contains(query, "inurl:") {
					t.Errorf("google query %q is sent to %v", query, options.Engine)
				}
			}
		})
	}
}
