package runner

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"strings"
	"time"

	"github.com/projectdiscovery/gologger"
	"github.com/projectdiscovery/uncover"
	"github.com/projectdiscovery/uncover/sources"
	"github.com/projectdiscovery/utils/errkit"
	stringsutil "github.com/projectdiscovery/utils/strings"
)

// Runner is an instance of the uncover enumeration
// client used to orchestrate the whole process.
type Runner struct {
	options      *Options
	service      *uncover.Service
	outputWriter *OutputWriter
}

// NewRunner creates a new runner struct instance by parsing
// the configuration options, configuring sources, reading lists
// and setting up loggers, etc.
func NewRunner(options *Options) (*Runner, error) {
	runner := &Runner{options: options}
	appendAllQueries(options)

	engineList := options.Engine
	if options.CheckCredits && len(options.Engine) == 0 {
		engineList = uncover.AllBalanceAgents()
	}

	opts := uncover.Options{
		Agents:   engineList,
		Queries:  options.Query,
		Limit:    options.Limit,
		MaxRetry: options.Retries,
		Timeout:  options.Timeout,
		Proxy:    options.Proxy,
	}
	// left unset, uncover.New applies its own default rate limit
	switch {
	case options.RateLimitMinute > 0:
		opts.RateLimit = uint(options.RateLimitMinute)
		opts.RateLimitUnit = time.Minute
	case options.RateLimit > 0:
		opts.RateLimit = uint(options.RateLimit)
		opts.RateLimitUnit = time.Second
	}
	service, err := uncover.New(&opts)
	if err != nil {
		return nil, err
	}
	runner.service = service

	runner.outputWriter, err = NewOutputWriter()
	if err != nil {
		return nil, err
	}

	if !options.Verbose {
		runner.outputWriter.AddWriters(os.Stdout)
	}
	if runner.options.OutputFile != "" {
		outputFile, err := os.Create(runner.options.OutputFile)
		if err != nil {
			return nil, errkit.Newf("could not create output file %s: %s", options.OutputFile, err)
		}
		runner.outputWriter.AddWriters(outputFile)
	}
	return runner, nil
}

// Run runs the subdomain enumeration flow or credit balance check
func (r *Runner) Run(ctx context.Context) error {
	if r.options.CheckCredits {
		if err := r.CheckCredits(ctx); err != nil {
			reportRunFailure(os.Stderr, err)
			return &ReportedError{Err: err}
		}
		return nil
	}

	// CSV is only the effective format when no higher-precedence output mode
	// (JSON/Raw) is set; otherwise skip the header so we don't emit a stray row.
	csvOutput := r.options.CSV && !r.options.JSON && !r.options.Raw
	var csvFields []string
	if csvOutput {
		csvFields = parseFields(r.options.OutputFields)
		r.outputWriter.WriteCSVRow(csvFields)
	}

	resultCallback := func(result sources.Result) {
		optionFields := r.options.OutputFields
		switch {
		case result.Error != nil:
			gologger.Warning().Label(result.Source).Msgf("%s\n", result.Error.Error())
		case r.options.JSON:
			gologger.Verbose().Label(result.Source).Msgf("%s\n", result.JSON())
			r.outputWriter.WriteJsonData(result)
		case r.options.Raw:
			gologger.Verbose().Label(result.Source).Msgf("%s\n", result.RawData())
			r.outputWriter.WriteString(result.RawData())
		case csvOutput:
			if r.options.Verbose {
				gologger.Verbose().Label(result.Source).Msgf("%s\n", strings.Join(getFieldValues(result, csvFields), ","))
			}
			r.outputWriter.WriteCSVData(result, csvFields)
		default:
			port := fmt.Sprint(result.Port)
			replacer := strings.NewReplacer(
				"ip", result.IP,
				"host", result.Host,
				"port", port,
				"url", result.Url,
			)
			if (result.IP == "" || port == "0") && stringsutil.ContainsAny(r.options.OutputFields, "ip", "port") {
				optionFields = "host"
			}
			outData := replacer.Replace(optionFields)
			searchFor := []string{result.IP, port}
			if result.Host != "" || r.options.OutputFile != "" {
				searchFor = append(searchFor, result.Host)
			}
			if stringsutil.ContainsAny(outData, searchFor...) && !r.outputWriter.findDuplicate(outData, false) {
				if r.options.Verbose {
					gologger.Info().Label(result.Source).Msg(outData)
				}
				r.outputWriter.WriteString(outData)
			}
		}
	}
	err := r.service.ExecuteWithCallback(ctx, resultCallback)
	if err != nil {
		reportRunFailure(os.Stderr, err)
		return &ReportedError{Err: err}
	}
	return nil
}

// ReportedError is an error whose reason has already been written to stderr, so
// the caller can exit non-zero without printing it a second time.
type ReportedError struct{ Err error }

func (e *ReportedError) Error() string { return e.Err.Error() }

func (e *ReportedError) Unwrap() error { return e.Err }

// reportRunFailure writes the reason a run delivered nothing to stderr, where
// -silent cannot hide it.
//
// gologger drops every level above Silent in silent mode - measured, both
// gologger.Error() and gologger.Warning() print nothing then, with or without a
// label - so a run in which every source failed printed nothing at all and exited
// 0, which a pipeline cannot tell from a run that found nothing. Results go to
// stdout, so the line belongs on stderr and cannot be mistaken for one.
func reportRunFailure(w io.Writer, err error) {
	if err == nil {
		return
	}
	// Nothing better to do with a failure to write the reason itself.
	_, _ = fmt.Fprintf(w, "[WRN] %s\n", err)
}

// CheckCredits queries account remaining credits across configured search engine providers
func (r *Runner) CheckCredits(ctx context.Context) error {
	allProvidersMode := len(r.options.Engine) == 0
	balanceCallback := func(balance *sources.AccountBalance) {
		if r.options.JSON {
			data, err := json.Marshal(balance)
			if err == nil {
				if r.options.Verbose {
					gologger.Silent().Msg(string(data))
				}
				r.outputWriter.WriteString(string(data))
			}
		} else {
			msg := fmt.Sprintf("[%s] %s", balance.Engine, balance.String())
			gologger.Info().Msg(msg)
			r.outputWriter.WriteString(msg)
		}
	}
	return r.service.ExecuteCheckCredits(ctx, allProvidersMode, balanceCallback)
}

// Close closes its resources
func (r *Runner) Close() {
	if r.outputWriter != nil {
		r.outputWriter.Close()
	}
}
