package runner

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/projectdiscovery/uncover"
	"github.com/projectdiscovery/uncover/sources"
	"github.com/stretchr/testify/require"
)

func TestValidateOptions_CheckCredits(t *testing.T) {
	// Standard mode without query should fail validation
	opts := &Options{
		CheckCredits: false,
	}
	err := opts.validateOptions()
	require.Error(t, err)
	require.Contains(t, err.Error(), "no query provided")

	// CheckCredits enabled does not require a query
	optsCredit := &Options{
		CheckCredits: true,
	}
	err = optsCredit.validateOptions()
	require.NoError(t, err)

	// Both verbose and silent fails even with CheckCredits
	optsConflicting := &Options{
		CheckCredits: true,
		Verbose:      true,
		Silent:       true,
	}
	err = optsConflicting.validateOptions()
	require.Error(t, err)
	require.Contains(t, err.Error(), "both verbose and silent mode specified")
}

func TestNewRunner_CheckCredits_DefaultEngines(t *testing.T) {
	isolateProviderConfig(t)
	opts := &Options{
		CheckCredits: true,
	}
	r, err := NewRunner(opts)
	require.NoError(t, err)
	defer r.Close()

	// When CheckCredits is enabled and no engine is specified, all balance agents should be initialized
	expectedAgents := uncover.AllBalanceAgents()
	require.Equal(t, len(expectedAgents), len(r.service.Agents))
}

func TestNewRunner_CheckCredits_ExplicitEngines(t *testing.T) {
	isolateProviderConfig(t)
	opts := &Options{
		CheckCredits: true,
		Engine:       []string{"shodan", "censys"},
	}
	r, err := NewRunner(opts)
	require.NoError(t, err)
	defer r.Close()

	require.Equal(t, 2, len(r.service.Agents))
}

func TestRunner_CheckCredits_NoKeys(t *testing.T) {
	isolateProviderConfig(t)
	tmpFile, err := os.CreateTemp("", "uncover-test-output-*.txt")
	require.NoError(t, err)
	defer func() { _ = os.Remove(tmpFile.Name()) }()
	_ = tmpFile.Close()

	opts := &Options{
		CheckCredits: true,
		OutputFile:   tmpFile.Name(),
	}
	r, err := NewRunner(opts)
	require.NoError(t, err)
	defer r.Close()

	// Running check credits with all providers when no keys configured should complete cleanly
	err = r.Run(context.Background())
	require.NoError(t, err)
}

func isolateProviderConfig(t *testing.T) {
	t.Helper()
	origConfig := sources.DefaultProviderConfigLocation
	sources.DefaultProviderConfigLocation = filepath.Join(t.TempDir(), "provider-config.yaml")
	t.Cleanup(func() {
		sources.DefaultProviderConfigLocation = origConfig
	})
	for _, env := range []string{
		"SHODAN_API_KEY",
		"HUNTER_API_KEY",
		"QUAKE_TOKEN",
		"NETLAS_API_KEY",
		"CRIMINALIP_API_KEY",
		"PUBLICWWW_API_KEY",
		"HUNTERHOW_API_KEY",
		"ZOOMEYE_API_KEY",
		"DRIFTNET_API_KEY",
		"DAYDAYMAP_API_KEY",
		"FOFA_EMAIL",
		"FOFA_KEY",
		"CENSYS_API_TOKEN",
		"CENSYS_ORGANIZATION_ID",
		"GOOGLE_API_KEY",
		"GOOGLE_API_CX",
		"ODIN_API_KEY",
		"ONYPHE_API_KEY",
		"GREYNOISE_API_KEY",
		"NERDYDATA_API_KEY",
	} {
		t.Setenv(env, "")
	}
}

func TestOutputWriter_WriteCSVData(t *testing.T) {
	writer, err := NewOutputWriter()
	if err != nil {
		t.Fatalf("Failed to create OutputWriter: %s", err)
	}

	var buf bytes.Buffer
	writer.AddWriters(&buf)

	fields := []string{"ip", "port", "host"}
	writer.WriteCSVRow(fields)

	// Host contains a comma and quotes to exercise RFC-4180 escaping.
	result := sources.Result{
		IP:   "192.168.1.1",
		Port: 80,
		Host: `local,"host"`,
	}

	writer.WriteCSVData(result, fields)
	// A second identical write must be suppressed as a duplicate.
	writer.WriteCSVData(result, fields)

	expected := "ip,port,host\n192.168.1.1,80,\"local,\"\"host\"\"\"\n"
	if got := buf.String(); got != expected {
		t.Fatalf("unexpected CSV output:\n got: %q\nwant: %q", got, expected)
	}
}

func TestOutputWriter_WriteCSVData_DistinctProjections(t *testing.T) {
	writer, err := NewOutputWriter()
	if err != nil {
		t.Fatalf("Failed to create OutputWriter: %s", err)
	}

	var buf bytes.Buffer
	writer.AddWriters(&buf)

	// Same IP but different hosts must produce two rows when host is projected.
	writer.WriteCSVData(sources.Result{IP: "1.1.1.1", Port: 80, Host: "a.example.com"}, []string{"ip", "port", "host"})
	writer.WriteCSVData(sources.Result{IP: "1.1.1.1", Port: 80, Host: "b.example.com"}, []string{"ip", "port", "host"})

	expected := "1.1.1.1,80,a.example.com\n1.1.1.1,80,b.example.com\n"
	if got := buf.String(); got != expected {
		t.Fatalf("distinct rows were incorrectly deduplicated:\n got: %q\nwant: %q", got, expected)
	}
}

func TestGetFieldValues(t *testing.T) {
	result := sources.Result{IP: "1.1.1.1", Port: 443, Host: "example.com", Url: "https://example.com"}
	got := getFieldValues(result, []string{"IP", "port", "host", "url", "unknown"})
	want := []string{"1.1.1.1", "443", "example.com", "https://example.com", ""}

	if len(got) != len(want) {
		t.Fatalf("expected %d values, got %d (%v)", len(want), len(got), got)
	}
	for i := range want {
		if got[i] != want[i] {
			t.Errorf("field %d: expected %q, got %q", i, want[i], got[i])
		}
	}
}

func TestParseFields(t *testing.T) {
	tests := []struct {
		input    string
		expected []string
	}{
		{"ip,port,host", []string{"ip", "port", "host"}},
		{"ip:port:host", []string{"ip", "port", "host"}},
		{"ip;port;host", []string{"ip", "port", "host"}},
		{"ip port host", []string{"ip", "port", "host"}},
		{"ip\tport\thost", []string{"ip", "port", "host"}},
		{"ip\nport\nhost", []string{"ip", "port", "host"}},
	}

	for _, tt := range tests {
		actual := parseFields(tt.input)
		if len(actual) != len(tt.expected) {
			t.Errorf("For %q expected length %d, got %d", tt.input, len(tt.expected), len(actual))
			continue
		}
		for i, v := range actual {
			if v != tt.expected[i] {
				t.Errorf("For %q expected index %d to be %q, got %q", tt.input, i, tt.expected[i], v)
			}
		}
	}
}

type fakeBalanceAgent struct {
	name    string
	balance *sources.AccountBalance
}

func (f fakeBalanceAgent) Name() string { return f.name }

func (f fakeBalanceAgent) Query(ctx context.Context, session *sources.Session, query *sources.Query) (chan sources.Result, error) {
	ch := make(chan sources.Result)
	close(ch)
	return ch, nil
}

func (f fakeBalanceAgent) Balance(ctx context.Context, session *sources.Session) (*sources.AccountBalance, error) {
	return f.balance, nil
}

func TestRunner_CheckCredits_JSONSingleLine(t *testing.T) {
	isolateProviderConfig(t)

	tests := []struct {
		name           string
		verbose        bool
		withOutputFile bool
	}{
		{name: "default", verbose: false, withOutputFile: false},
		{name: "with_output_file", verbose: false, withOutputFile: true},
		{name: "verbose", verbose: true, withOutputFile: false},
		{name: "verbose_with_output_file", verbose: true, withOutputFile: true},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			origStdout := os.Stdout
			rPipe, wPipe, err := os.Pipe()
			require.NoError(t, err)
			os.Stdout = wPipe
			t.Cleanup(func() {
				os.Stdout = origStdout
				_ = rPipe.Close()
				_ = wPipe.Close()
			})

			var outPath string
			if tt.withOutputFile {
				outPath = filepath.Join(t.TempDir(), "credits.json")
			}

			opts := &Options{
				CheckCredits: true,
				JSON:         true,
				Verbose:      tt.verbose,
				OutputFile:   outPath,
				Engine:       []string{"shodan"},
			}
			r, err := NewRunner(opts)
			require.NoError(t, err)

			expected := &sources.AccountBalance{
				Engine:    "shodan",
				Remaining: 42,
			}
			r.service.Agents = []sources.Agent{
				fakeBalanceAgent{name: "shodan", balance: expected},
			}

			err = r.Run(context.Background())
			require.NoError(t, err)
			r.Close()

			_ = wPipe.Close()
			os.Stdout = origStdout

			stdoutBytes, err := io.ReadAll(rPipe)
			require.NoError(t, err)
			stdoutLines := strings.Split(strings.TrimSpace(string(stdoutBytes)), "\n")
			require.Len(t, stdoutLines, 1, "expected exactly 1 JSON line on stdout, got: %q", string(stdoutBytes))

			var gotStdout sources.AccountBalance
			require.NoError(t, json.Unmarshal([]byte(stdoutLines[0]), &gotStdout))
			require.Equal(t, expected.Engine, gotStdout.Engine)
			require.Equal(t, expected.Remaining, gotStdout.Remaining)

			if tt.withOutputFile {
				fileBytes, err := os.ReadFile(outPath)
				require.NoError(t, err)
				fileLines := strings.Split(strings.TrimSpace(string(fileBytes)), "\n")
				require.Len(t, fileLines, 1, "expected exactly 1 JSON line in output file, got: %q", string(fileBytes))

				var gotFile sources.AccountBalance
				require.NoError(t, json.Unmarshal([]byte(fileLines[0]), &gotFile))
				require.Equal(t, expected.Engine, gotFile.Engine)
				require.Equal(t, expected.Remaining, gotFile.Remaining)
			}
		})
	}
}

// A run that delivered nothing because every source failed has to say so where
// -silent cannot hide it. gologger drops every level above Silent in silent mode,
// so the reason goes to stderr, which a pipeline reading results on stdout does
// not see.
func TestReportRunFailureWritesTheReasonToStderr(t *testing.T) {
	var buf bytes.Buffer
	reportRunFailure(&buf, errors.New("no results: 1 source(s) failed: dial tcp 127.0.0.1:1: connect: connection refused"))
	require.Contains(t, buf.String(), "[WRN] no results: 1 source(s) failed")
	require.Contains(t, buf.String(), "connection refused")

	// A successful run says nothing.
	buf.Reset()
	reportRunFailure(&buf, nil)
	require.Empty(t, buf.String())
}
