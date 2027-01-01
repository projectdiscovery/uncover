package runner

import (
	"encoding/json"
	"os"
	"path/filepath"
	"slices"

	"errors"

	awesomesearchqueries "github.com/projectdiscovery/awesome-search-queries"
	"github.com/projectdiscovery/goflags"
	"github.com/projectdiscovery/gologger"
	"github.com/projectdiscovery/gologger/formatter"
	"github.com/projectdiscovery/gologger/levels"
	"github.com/projectdiscovery/uncover/sources"
	"github.com/projectdiscovery/utils/errkit"
	fileutil "github.com/projectdiscovery/utils/file"
	folderutil "github.com/projectdiscovery/utils/folder"
	genericutil "github.com/projectdiscovery/utils/generic"
	updateutils "github.com/projectdiscovery/utils/update"
)

var (
	// cli flags config file location
	defaultConfigLocation = filepath.Join(folderutil.AppConfigDirOrDefault(".uncover-config", "uncover"), "config.yaml")
)

// Options contains the configuration options for tuning the enumeration process.
type Options struct {
	Query                goflags.StringSlice
	Engine               goflags.StringSlice
	AwesomeSearchQueries goflags.StringSlice
	ConfigFile           string
	ProviderFile         string
	OutputFile           string
	OutputFields         string
	JSON                 bool
	Raw                  bool
	CSV                  bool
	Limit                int
	Silent               bool
	Verbose              bool
	NoColor              bool
	Timeout              int
	RateLimit            int
	RateLimitMinute      int
	Retries              int
	Proxy                string
	Shodan               goflags.StringSlice
	ShodanIdb            goflags.StringSlice
	Fofa                 goflags.StringSlice
	Censys               goflags.StringSlice
	Quake                goflags.StringSlice
	Netlas               goflags.StringSlice
	Hunter               goflags.StringSlice
	ZoomEye              goflags.StringSlice
	CriminalIP           goflags.StringSlice
	Publicwww            goflags.StringSlice
	HunterHow            goflags.StringSlice
	Google               goflags.StringSlice
	Odin                 goflags.StringSlice
	Onyphe               goflags.StringSlice
	Driftnet             goflags.StringSlice
	GreyNoise            goflags.StringSlice
	Daydaymap            goflags.StringSlice
	NerdyData            goflags.StringSlice
	ScanMalware          goflags.StringSlice
	SubdomainCenter      goflags.StringSlice
	Modat                goflags.StringSlice
	SearchApi            goflags.StringSlice
	DisableUpdateCheck   bool
	CheckCredits         bool
}

// ParseOptions parses the command line flags provided by a user
func ParseOptions() *Options {
	options := &Options{}
	flagSet := goflags.NewFlagSet()
	flagSet.SetDescription(`quickly discover exposed assets on the internet using multiple search engines.`)

	flagSet.CreateGroup("input", "Input",
		flagSet.StringSliceVarP(&options.Query, "query", "q", nil, "search query, supports: stdin,file,config input (example: -q 'example query', -q 'query.txt')", goflags.FileStringSliceOptions),
		flagSet.StringSliceVarP(&options.Engine, "engine", "e", nil, "search engine to query (shodan,shodan-idb,fofa,censys,quake,hunter,zoomeye,netlas,publicwww,criminalip,hunterhow,google,odin,onyphe,driftnet,greynoise,daydaymap,nerdydata,scanmalware,subdomaincenter,modat,searchapi) (default shodan)", goflags.FileNormalizedStringSliceOptions),
		flagSet.StringSliceVarP(&options.AwesomeSearchQueries, "awesome-search-queries", "asq", nil, "use awesome search queries to discover exposed assets on the internet (example: -asq 'jira')", goflags.FileStringSliceOptions),
	)

	flagSet.CreateGroup("search-engine", "Search-Engine",
		flagSet.StringSliceVarP(&options.Shodan, "shodan", "s", nil, "search query for shodan (example: -shodan 'query.txt')", goflags.FileStringSliceOptions),
		flagSet.StringSliceVarP(&options.ShodanIdb, "shodan-idb", "sd", nil, "search query for shodan-idb (example: -shodan-idb 'query.txt')", goflags.FileStringSliceOptions),
		flagSet.StringSliceVarP(&options.Fofa, "fofa", "ff", nil, "search query for fofa (example: -fofa 'query.txt')", goflags.FileStringSliceOptions),
		flagSet.StringSliceVarP(&options.Censys, "censys", "cs", nil, "search query for censys (example: -censys 'query.txt')", goflags.FileStringSliceOptions),
		flagSet.StringSliceVarP(&options.Quake, "quake", "qk", nil, "search query for quake (example: -quake 'query.txt')", goflags.FileStringSliceOptions),
		flagSet.StringSliceVarP(&options.Hunter, "hunter", "ht", nil, "search query for hunter (example: -hunter 'query.txt')", goflags.FileStringSliceOptions),
		flagSet.StringSliceVarP(&options.ZoomEye, "zoomeye", "ze", nil, "search query for zoomeye (example: -zoomeye 'query.txt')", goflags.FileStringSliceOptions),
		flagSet.StringSliceVarP(&options.Netlas, "netlas", "ne", nil, "search query for netlas (example: -netlas 'query.txt')", goflags.FileStringSliceOptions),
		flagSet.StringSliceVarP(&options.CriminalIP, "criminalip", "cl", nil, "search query for criminalip (example: -criminalip 'query.txt')", goflags.FileStringSliceOptions),
		flagSet.StringSliceVarP(&options.Publicwww, "publicwww", "pw", nil, "search query for publicwww (example: -publicwww 'query.txt')", goflags.FileStringSliceOptions),
		flagSet.StringSliceVarP(&options.HunterHow, "hunterhow", "hh", nil, "search query for hunterhow (example: -hunterhow 'query.txt')", goflags.FileStringSliceOptions),
		flagSet.StringSliceVarP(&options.Google, "google", "gg", nil, "search query for google (example: -google 'query.txt')", goflags.FileStringSliceOptions),
		flagSet.StringSliceVarP(&options.Odin, "odin", "od", nil, "search query for odin (example: -odin 'query.txt')", goflags.FileStringSliceOptions),
		flagSet.StringSliceVarP(&options.Onyphe, "onyphe", "on", nil, "search query for onyphe (example: -onyphe 'query.txt')", goflags.FileStringSliceOptions),
		flagSet.StringSliceVarP(&options.Driftnet, "driftnet", "df", nil, "search query for driftnet (example: -driftnet 'query.txt')", goflags.FileStringSliceOptions),
		flagSet.StringSliceVarP(&options.GreyNoise, "greynoise", "gn", nil, "search query for greynoise (example: -greynoise 'query.txt')", goflags.FileStringSliceOptions),
		flagSet.StringSliceVarP(&options.Daydaymap, "daydaymap", "ddm", nil, "search query for daydaymap (example: -daydaymap 'query.txt')", goflags.FileStringSliceOptions),
		flagSet.StringSliceVarP(&options.NerdyData, "nerdydata", "nd", nil, "search query for NerdyData (example: -nerdydata 'query.txt')", goflags.FileStringSliceOptions),
		flagSet.StringSliceVarP(&options.ScanMalware, "scanmalware", "sm", nil, "search query for ScanMalware (example: -scanmalware 'domain:*.example.com')", goflags.FileStringSliceOptions),
		flagSet.StringSliceVarP(&options.SubdomainCenter, "subdomaincenter", "sdc", nil, "subdomain label to search for with subdomain center (example: -subdomaincenter 'vpn domain:example.com')", goflags.FileStringSliceOptions),
		flagSet.StringSliceVarP(&options.Modat, "modat", "md", nil, "search query for modat (example: -modat 'query.txt')", goflags.FileStringSliceOptions),
		flagSet.StringSliceVarP(&options.SearchApi, "searchapi", "sa", nil, "search query for google through searchapi (example: -searchapi 'query.txt')", goflags.FileStringSliceOptions),
		flagSet.BoolVarP(&options.CheckCredits, "check-credits", "cc", false, "check remaining credits for configured providers"),
		flagSet.BoolVar(&options.CheckCredits, "credits", false, "check remaining credits for configured providers"),
	)

	flagSet.CreateGroup("config", "Config",
		flagSet.StringVarP(&options.ProviderFile, "provider", "pc", sources.DefaultProviderConfigLocation, "provider configuration file"),
		flagSet.StringVar(&options.ConfigFile, "config", defaultConfigLocation, "flag configuration file"),
		flagSet.IntVar(&options.Timeout, "timeout", 30, "timeout in seconds"),
		flagSet.IntVarP(&options.RateLimit, "rate-limit", "rl", 0, "maximum number of http requests to send per second"),
		flagSet.IntVarP(&options.RateLimitMinute, "rate-limit-minute", "rlm", 0, "maximum number of requests to send per minute"),
		flagSet.IntVar(&options.Retries, "retry", 2, "number of times to retry a failed request"),
		flagSet.StringVar(&options.Proxy, "proxy", "", "http proxy to use with uncover"),
	)

	flagSet.CreateGroup("update", "Update",
		flagSet.CallbackVarP(GetUpdateCallback(), "update", "up", "update uncover to latest version"),
		flagSet.BoolVarP(&options.DisableUpdateCheck, "disable-update-check", "duc", false, "disable automatic uncover update check"),
	)

	flagSet.CreateGroup("output", "Output",
		flagSet.StringVarP(&options.OutputFile, "output", "o", "", "output file to write found results"),
		flagSet.StringVarP(&options.OutputFields, "field", "f", "ip:port", "field to display in output (ip,port,host)"),
		flagSet.BoolVarP(&options.JSON, "json", "j", false, "write output in JSONL(ines) format"),
		flagSet.BoolVarP(&options.Raw, "raw", "r", false, "write raw output as received by the remote api"),
		flagSet.BoolVarP(&options.CSV, "csv", "c", false, "write output in CSV format"),
		flagSet.IntVarP(&options.Limit, "limit", "l", 100, "limit the number of results to return"),
		flagSet.BoolVarP(&options.NoColor, "no-color", "nc", false, "disable colors in output"),
	)

	flagSet.CreateGroup("debug", "Debug",
		flagSet.BoolVar(&options.Silent, "silent", false, "show only results in output"),
		flagSet.CallbackVar(versionCallback, "version", "show version of the project"),
		flagSet.BoolVar(&options.Verbose, "v", false, "show verbose output"),
	)

	if err := flagSet.Parse(); err != nil {
		gologger.Fatal().Msg(err.Error())
	}

	options.configureOutput()
	showBanner()

	if !options.DisableUpdateCheck {
		latestVersion, err := updateutils.GetToolVersionCallback("uncover", version)()
		if err != nil {
			if options.Verbose {
				gologger.Error().Msgf("uncover version check failed: %v", err.Error())
			}
		} else {
			gologger.Info().Msgf("Current uncover version %v %v", version, updateutils.GetVersionDescription(version, latestVersion))
		}
	}

	if options.ConfigFile != defaultConfigLocation {
		_ = options.loadConfigFrom(options.ConfigFile)
	}

	if options.ProviderFile != sources.DefaultProviderConfigLocation {
		sources.DefaultProviderConfigLocation = options.ProviderFile
	}

	if genericutil.EqualsAll(0,
		len(options.Engine),
		len(options.Shodan),
		len(options.Censys),
		len(options.Quake),
		len(options.Fofa),
		len(options.ShodanIdb),
		len(options.Hunter),
		len(options.ZoomEye),
		len(options.Netlas),
		len(options.CriminalIP),
		len(options.Publicwww),
		len(options.HunterHow),
		len(options.Google),
		len(options.Odin),
		len(options.Onyphe),
		len(options.Driftnet),
		len(options.GreyNoise),
		len(options.Daydaymap),
		len(options.NerdyData),
		len(options.ScanMalware),
		len(options.SubdomainCenter),
		len(options.Modat),
		len(options.SearchApi)) {
		if !options.CheckCredits {
			options.Engine = append(options.Engine, "shodan")
		}
	}

	// we make the assumption that input queries aren't that much
	if fileutil.HasStdin() {
		for query, err := range fileutil.LinesReader(os.Stdin) {
			if err != nil {
				gologger.Fatal().Msgf("couldn't read stdin: %s\n", err)
			}
			options.Query = append(options.Query, query)
		}
	}

	if len(options.AwesomeSearchQueries) > 0 {
		if err := options.useAwesomeSearchQueries(options.AwesomeSearchQueries); err != nil {
			gologger.Fatal().Msgf("could not use awesome search queries: %s\n", err)
		}
	}

	// Validate the options passed by the user and if any
	// invalid options have been used, exit.
	options.configureOutput()
	if err := options.validateOptions(); err != nil {
		gologger.Fatal().Msgf("Program exiting: %s\n", err)
	}

	return options
}

// configureOutput configures the output on the screen
func (options *Options) configureOutput() {
	// If the user desires verbose output, show verbose output
	if options.Verbose {
		gologger.DefaultLogger.SetMaxLevel(levels.LevelVerbose)
	}
	if options.NoColor {
		gologger.DefaultLogger.SetFormatter(formatter.NewCLI(true))
	}
	if options.Silent {
		gologger.DefaultLogger.SetMaxLevel(levels.LevelSilent)
	}
	if options.CSV && options.OutputFields == "ip:port" {
		options.OutputFields = "ip,port,host"
	}
}

func (options *Options) loadConfigFrom(location string) error {
	if !fileutil.FileExists(location) {
		return errkit.Newf("config file %s does not exist", location)
	}
	return fileutil.Unmarshal(fileutil.YAML, []byte(location), options)
}

// validateOptions validates the configuration options passed
func (options *Options) validateOptions() error {
	// Both verbose and silent flags were used
	if options.Verbose && options.Silent {
		return errors.New("both verbose and silent mode specified")
	}

	// Only one output format may be selected at a time.
	formats := 0
	for _, enabled := range []bool{options.JSON, options.Raw, options.CSV} {
		if enabled {
			formats++
		}
	}
	if formats > 1 {
		return errors.New("only one of -json, -raw, -csv can be used at a time")
	}

	if options.CheckCredits {
		return nil
	}

	// Check if domain, list of domains, or stdin info was provided.
	// If none was provided, then return.
	if genericutil.EqualsAll(0,
		len(options.Query),
		len(options.Shodan),
		len(options.Censys),
		len(options.Quake),
		len(options.Fofa),
		len(options.ShodanIdb),
		len(options.Hunter),
		len(options.ZoomEye),
		len(options.Netlas),
		len(options.CriminalIP),
		len(options.Publicwww),
		len(options.HunterHow),
		len(options.Google),
		len(options.Odin),
		len(options.Onyphe),
		len(options.Driftnet),
		len(options.GreyNoise),
		len(options.Daydaymap),
		len(options.NerdyData),
		len(options.ScanMalware),
		len(options.SubdomainCenter),
		len(options.Modat),
		len(options.SearchApi)) {
		return errors.New("no query provided")
	}

	// Validate threads and options

	if genericutil.EqualsAll(0,
		len(options.Engine),
		len(options.Shodan),
		len(options.Censys),
		len(options.Quake),
		len(options.Fofa),
		len(options.ShodanIdb),
		len(options.Hunter),
		len(options.ZoomEye),
		len(options.Netlas),
		len(options.CriminalIP),
		len(options.Publicwww),
		len(options.HunterHow),
		len(options.Google),
		len(options.Odin),
		len(options.Onyphe),
		len(options.Driftnet),
		len(options.GreyNoise),
		len(options.Daydaymap),
		len(options.NerdyData),
		len(options.ScanMalware),
		len(options.SubdomainCenter),
		len(options.Modat),
		len(options.SearchApi)) {
		return errors.New("no engine specified")
	}

	return nil
}

func versionCallback() {
	gologger.Info().Msgf("Current Version: %s\n", version)
	gologger.Info().Msgf("Uncover ConfigDir: %s\n", folderutil.AppConfigDirOrDefault(".uncover-config", "uncover"))
	os.Exit(0)
}

func appendQuery(options *Options, name string, queries ...string) {
	if len(queries) > 0 {
		if !slices.Contains(options.Engine, name) {
			options.Engine = append(options.Engine, name)
		}

		for _, query := range queries {
			if !slices.Contains(options.Query, query) {
				options.Query = append(options.Query, query)
			}
		}
	}
}

func appendAllQueries(options *Options) {
	appendQuery(options, "shodan", options.Shodan...)
	appendQuery(options, "shodan-idb", options.ShodanIdb...)
	appendQuery(options, "fofa", options.Fofa...)
	appendQuery(options, "censys", options.Censys...)
	appendQuery(options, "quake", options.Quake...)
	appendQuery(options, "hunter", options.Hunter...)
	appendQuery(options, "zoomeye", options.ZoomEye...)
	appendQuery(options, "netlas", options.Netlas...)
	appendQuery(options, "criminalip", options.CriminalIP...)
	appendQuery(options, "publicwww", options.Publicwww...)
	appendQuery(options, "hunterhow", options.HunterHow...)
	appendQuery(options, "google", options.Google...)
	appendQuery(options, "odin", options.Odin...)
	appendQuery(options, "onyphe", options.Onyphe...)
	appendQuery(options, "driftnet", options.Driftnet...)
	appendQuery(options, "greynoise", options.GreyNoise...)
	appendQuery(options, "daydaymap", options.Daydaymap...)
	appendQuery(options, "nerdydata", options.NerdyData...)
	appendQuery(options, "scanmalware", options.ScanMalware...)
	appendQuery(options, "subdomaincenter", options.SubdomainCenter...)
	appendQuery(options, "modat", options.Modat...)
	appendQuery(options, "searchapi", options.SearchApi...)
}

func (options *Options) useAwesomeSearchQueries(awesomeSearchQueries []string) error {
	data, err := awesomesearchqueries.GetQueries()
	if err != nil {
		return err
	}

	var queries []awesomesearchqueries.Query
	if err := json.Unmarshal(data, &queries); err != nil {
		return err
	}

	// TODO: This is ugly. Improve this by adding direct query support in awesome-search-queries.
	for _, query := range awesomeSearchQueries {
		for _, engine := range queries {
			if engine.Name == query {
				for _, engine := range engine.Engines {
					appendQuery(options, engine.Platform, engine.Queries...)
				}
			}
		}
	}
	return nil
}
