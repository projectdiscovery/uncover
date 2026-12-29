package runner

import (
	"bytes"
	"testing"

	"github.com/projectdiscovery/uncover/sources"
)

func TestFormatResultPrintsAnAddress(t *testing.T) {
	for _, tc := range []struct {
		name    string
		result  sources.Result
		fields  string
		file    bool
		want    string
		printed bool
	}{
		{name: "ip and port", result: sources.Result{IP: "1.1.1.1", Port: 443}, fields: "ip:port", want: "1.1.1.1:443", printed: true},
		{name: "host only falls back to the host", result: sources.Result{Host: "a.example.com"}, fields: "ip:port", want: "a.example.com", printed: true},
		{name: "url", result: sources.Result{Url: "https://a.example.com"}, fields: "url", want: "https://a.example.com", printed: true},
		{name: "custom template", result: sources.Result{IP: "1.1.1.1", Port: 8443}, fields: "https://ip:port/version", want: "https://1.1.1.1:8443/version", printed: true},
		// A result that carries no address is not a row: printing it would
		// leave a blank line in the output.
		{name: "no address", result: sources.Result{}, fields: "ip:port", printed: false},
		{name: "no address, custom template", result: sources.Result{}, fields: "https://ip:port/version", printed: false},
		{name: "no address, writing to a file", result: sources.Result{}, fields: "ip:port", file: true, printed: false},
		// A host that is the string "0" is still a host: only the port's zero
		// means "no port".
		{name: "host is a literal zero", result: sources.Result{Host: "0"}, fields: "ip:port", want: "0", printed: true},
		// A port with no address is not a row, however the template renders it.
		{name: "port only, default fields", result: sources.Result{Port: 443}, fields: "ip:port", printed: false},
		{name: "port only, literal template", result: sources.Result{Port: 443}, fields: "host:443", printed: false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			got, printed := formatResult(tc.result, tc.fields, tc.file)
			if printed != tc.printed {
				t.Fatalf("printed = %v, want %v (line %q)", printed, tc.printed, got)
			}
			if printed && got != tc.want {
				t.Fatalf("line = %q, want %q", got, tc.want)
			}
		})
	}
}

// The line the old guard produced for a result with no address was empty, and
// the writer turns an empty line into a blank one: this is the blank line the
// guard now stops before it is written.
func TestOutputWriterWritesABlankLineForAnEmptyString(t *testing.T) {
	writer, err := NewOutputWriter()
	if err != nil {
		t.Fatalf("failed to create OutputWriter: %s", err)
	}
	var buf bytes.Buffer
	writer.AddWriters(&buf)
	writer.WriteString("")
	if got := buf.String(); got != "\n" {
		t.Fatalf("wrote %q, want a blank line", got)
	}
}
