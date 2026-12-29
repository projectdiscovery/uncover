package uncover

import (
	"context"
	"fmt"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/projectdiscovery/gologger"
	"github.com/projectdiscovery/gologger/levels"
	"github.com/projectdiscovery/gologger/writer"
	"github.com/projectdiscovery/uncover/sources"
	"github.com/stretchr/testify/require"
)

type resultAgent struct {
	results chan sources.Result
}

func (a *resultAgent) Name() string { return "shodan-idb" }

func (a *resultAgent) Query(context.Context, *sources.Session, *sources.Query) (chan sources.Result, error) {
	return a.results, nil
}

func serviceWithResults(results chan sources.Result) *Service {
	return &Service{
		Options:  &Options{Agents: []string{"shodan-idb"}, Queries: []string{"test"}},
		Agents:   []sources.Agent{&resultAgent{results: results}},
		Session:  &sources.Session{},
		Provider: &sources.Provider{},
	}
}

func TestExecuteCancelsBlockedRelay(t *testing.T) {
	for _, bufferSize := range []int{0, DefaultChannelBuffSize} {
		t.Run(fmt.Sprintf("buffer=%d", bufferSize), func(t *testing.T) {
			originalBufferSize := DefaultChannelBuffSize
			DefaultChannelBuffSize = bufferSize
			t.Cleanup(func() { DefaultChannelBuffSize = originalBufferSize })

			ctx, cancel := context.WithCancel(context.Background())
			t.Cleanup(cancel)
			source := make(chan sources.Result)
			results, err := serviceWithResults(source).Execute(ctx)
			require.NoError(t, err)
			t.Cleanup(func() {
				cancel()
				close(source)
				// Also release a blocked relay if the regression is present.
				for range results {
				}
			})

			// The final unbuffered source send can only finish once the relay
			// has accepted a result that will not fit in its output buffer.
			for i := 0; i <= bufferSize; i++ {
				select {
				case source <- sources.Result{Host: fmt.Sprintf("host-%d", i)}:
				case <-time.After(5 * time.Second):
					t.Fatal("relay did not accept the source result")
				}
			}
			cancel()

			// Keep the consumer stopped while cancellation is handled. Draining
			// immediately would unblock the send and hide the goroutine leak.
			time.Sleep(100 * time.Millisecond)
			for i := 0; i < bufferSize; i++ {
				result := <-results
				require.Equal(t, fmt.Sprintf("host-%d", i), result.Host)
				require.NotZero(t, result.Timestamp)
			}
			select {
			case _, ok := <-results:
				require.False(t, ok, "relay delivered the blocked result after cancellation")
			case <-time.After(5 * time.Second):
				t.Fatal("result channel did not close after cancellation")
			}
		})
	}
}

func TestExecuteRelaysResults(t *testing.T) {
	source := make(chan sources.Result, 2)
	source <- sources.Result{Host: "first"}
	source <- sources.Result{Host: "second"}
	close(source)

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	results, err := serviceWithResults(source).Execute(ctx)
	require.NoError(t, err)
	var hosts []string
	for {
		select {
		case result, ok := <-results:
			if !ok {
				require.Equal(t, []string{"first", "second"}, hosts)
				return
			}
			require.NotZero(t, result.Timestamp)
			hosts = append(hosts, result.Host)
		case <-ctx.Done():
			t.Fatal("result channel did not close after the source finished")
		}
	}
}

func TestAllBalanceAgents(t *testing.T) {
	agents := AllBalanceAgents()
	require.NotEmpty(t, agents)
	require.Contains(t, agents, "shodan")
	require.Contains(t, agents, "censys")
	require.Contains(t, agents, "fofa")
	require.Contains(t, agents, "hunter")
	require.Contains(t, agents, "quake")
	require.Contains(t, agents, "zoomeye")
	require.Contains(t, agents, "netlas")
	require.Contains(t, agents, "criminalip")
}

func TestService_ExecuteCheckCredits_AllProvidersNoKeys(t *testing.T) {
	isolateProviderConfig(t)

	opts := &Options{
		Agents: AllBalanceAgents(),
	}
	s, err := New(opts)
	require.NoError(t, err)

	var receivedBalances []*sources.AccountBalance
	err = s.ExecuteCheckCredits(context.Background(), true, func(b *sources.AccountBalance) {
		receivedBalances = append(receivedBalances, b)
	})
	require.NoError(t, err)
	// When no keys are configured, allProvidersMode should skip without error
	require.Empty(t, receivedBalances)
}

func TestService_CheckCredits_Method(t *testing.T) {
	isolateProviderConfig(t)

	opts := &Options{
		Agents: []string{"shodan"},
	}
	s, err := New(opts)
	require.NoError(t, err)

	balances, err := s.CheckCredits(context.Background(), false)
	// Shodan with empty keys cannot answer. A credit check that asked a provider
	// and got nothing back is a failed check, not a provider with no balances.
	require.Error(t, err)
	require.Contains(t, err.Error(), "no balances")
	require.Empty(t, balances)
}

func isolateProviderConfig(t *testing.T) {
	t.Helper()
	origConfig := sources.DefaultProviderConfigLocation
	sources.DefaultProviderConfigLocation = filepath.Join(t.TempDir(), "provider-config.yaml")
	t.Cleanup(func() {
		sources.DefaultProviderConfigLocation = origConfig
	})
	for _, env := range providerEnvVars {
		t.Setenv(env, "")
	}
}

var providerEnvVars = []string{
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
}

type keyedAgent struct{ resultAgent }

func (a *keyedAgent) Name() string { return "shodan" }

type logWriter struct{ strings.Builder }

func (w *logWriter) Write(data []byte, _ levels.Level) { w.Builder.Write(data) }

func TestExecuteReportsMissingKeys(t *testing.T) {
	logs := &logWriter{}
	gologger.DefaultLogger.SetWriter(logs)
	t.Cleanup(func() { gologger.DefaultLogger.SetWriter(writer.NewCLI()) })

	source := make(chan sources.Result)
	close(source)
	service := serviceWithResults(source)
	service.Agents = append(service.Agents, &keyedAgent{})
	results, err := service.Execute(context.Background())
	require.NoError(t, err)
	for range results {
	}
	require.Contains(t, logs.String(), "shodan agent given but keys not found")
	require.NotContains(t, logs.String(), "%!")
}

// failingAgent cannot start: its query is refused before any result is read.
type failingAgent struct{ err error }

func (a *failingAgent) Name() string { return "shodan-idb" }

func (a *failingAgent) Query(context.Context, *sources.Session, *sources.Query) (chan sources.Result, error) {
	return nil, a.err
}

// errorResultAgent answers with one result that carries the failure instead of
// data, which is how a source reports a refused or unreachable request.
type errorResultAgent struct{ err error }

func (a *errorResultAgent) Name() string { return "shodan-idb" }

func (a *errorResultAgent) Query(context.Context, *sources.Session, *sources.Query) (chan sources.Result, error) {
	ch := make(chan sources.Result, 1)
	ch <- sources.Result{Source: a.Name(), Error: a.err}
	close(ch)
	return ch, nil
}

func serviceWithAgents(agents ...sources.Agent) *Service {
	return &Service{
		Options:  &Options{Agents: []string{"shodan-idb"}, Queries: []string{"test"}},
		Agents:   agents,
		Session:  &sources.Session{},
		Provider: &sources.Provider{},
	}
}

// A run where the only source failed delivered nothing, and the caller has to be
// able to tell that from a run that found nothing.
func TestExecuteWithCallbackReportsASourceThatCouldNotStart(t *testing.T) {
	cause := fmt.Errorf("dial tcp 127.0.0.1:1: connect: connection refused")
	service := serviceWithAgents(&failingAgent{err: cause})
	err := service.ExecuteWithCallback(context.Background(), func(sources.Result) {})
	require.Error(t, err)
	require.Contains(t, err.Error(), "no results")
	require.ErrorIs(t, err, cause)
}

// A source that answers with an error result is the same case as one that could
// not start: nothing was delivered.
func TestExecuteWithCallbackReportsAnErrorResult(t *testing.T) {
	cause := fmt.Errorf("unknown query field \"app\"")
	service := serviceWithAgents(&errorResultAgent{err: cause})
	err := service.ExecuteWithCallback(context.Background(), func(sources.Result) {})
	require.Error(t, err)
	require.ErrorIs(t, err, cause)
}

// One source answering is enough: a partial run delivered, and the failures are
// logged per source.
func TestExecuteWithCallbackSucceedsWhenOneSourceDelivered(t *testing.T) {
	results := make(chan sources.Result, 1)
	results <- sources.Result{Source: "shodan-idb", IP: "1.1.1.1", Port: 443}
	close(results)
	service := serviceWithAgents(&resultAgent{results: results}, &failingAgent{err: fmt.Errorf("refused")})
	var got []sources.Result
	err := service.ExecuteWithCallback(context.Background(), func(r sources.Result) { got = append(got, r) })
	require.NoError(t, err)
	require.Len(t, got, 1)
}

// Nothing failed and nothing was found is a successful empty run.
func TestExecuteWithCallbackSucceedsWhenNothingFailed(t *testing.T) {
	empty := make(chan sources.Result)
	close(empty)
	service := serviceWithAgents(&resultAgent{results: empty})
	require.NoError(t, service.ExecuteWithCallback(context.Background(), func(sources.Result) {}))
}

// balanceAgent answers the credit check, or fails it, without touching a network.
type balanceAgent struct {
	balance *sources.AccountBalance
	err     error
}

func (a *balanceAgent) Name() string { return "shodan" }

func (a *balanceAgent) Query(context.Context, *sources.Session, *sources.Query) (chan sources.Result, error) {
	return nil, nil
}

func (a *balanceAgent) Balance(context.Context, *sources.Session) (*sources.AccountBalance, error) {
	return a.balance, a.err
}

// A provider that answered is a successful check, even when another one failed.
func TestExecuteCheckCreditsSucceedsWhenAProviderAnswered(t *testing.T) {
	answered := &balanceAgent{balance: &sources.AccountBalance{Engine: "shodan", Remaining: 100}}
	failed := &balanceAgent{err: fmt.Errorf("invalid key")}
	service := serviceWithAgents(answered, failed)

	var got []*sources.AccountBalance
	err := service.ExecuteCheckCredits(context.Background(), false, func(b *sources.AccountBalance) { got = append(got, b) })
	require.NoError(t, err)
	require.Len(t, got, 1)
}

// Every provider failing is a failed check, and the cause has to reach the caller.
func TestExecuteCheckCreditsReportsEveryProviderFailing(t *testing.T) {
	cause := fmt.Errorf("invalid key")
	service := serviceWithAgents(&balanceAgent{err: cause})
	err := service.ExecuteCheckCredits(context.Background(), false, func(*sources.AccountBalance) {})
	require.Error(t, err)
	require.Contains(t, err.Error(), "no balances: 1 of 1 provider(s) failed")
	require.ErrorIs(t, err, cause)
}

// A cancelled run that recorded failures still reports them. Otherwise a run in
// which every source failed reads as a successful empty one whenever the
// cancellation and the closed channel are ready together, which select settles
// at random.
func TestExecuteWithCallbackReportsFailuresWhenTheContextIsCancelled(t *testing.T) {
	cause := fmt.Errorf("dial tcp 127.0.0.1:1: connect: connection refused")
	for i := 0; i < 50; i++ {
		service := serviceWithAgents(&failingAgent{err: cause})
		ctx, cancel := context.WithCancel(context.Background())
		cancel()

		err := service.ExecuteWithCallback(ctx, func(sources.Result) {})
		require.Error(t, err, "iteration %d read an all-failed cancelled run as a success", i)
		require.ErrorIs(t, err, cause)
	}
}

// One source can fail once per query, so the message counts failures rather than
// calling each one a source.
func TestRunFailuresCountsFailuresNotSources(t *testing.T) {
	failures := &runFailures{errs: []error{fmt.Errorf("first query"), fmt.Errorf("second query")}}
	err := failures.combine(0, nil)
	require.Error(t, err)
	require.Contains(t, err.Error(), "2 failure(s)")
}
