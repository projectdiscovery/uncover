package main

import (
	"context"
	"errors"
	"os"

	// Attempts to increase the OS file descriptors - Fail silently
	_ "github.com/projectdiscovery/fdmax/autofdmax"
	"github.com/projectdiscovery/gologger"
	"github.com/projectdiscovery/uncover/runner"
)

func main() {
	// Parse the command line flags and read config files
	options := runner.ParseOptions()

	newRunner, err := runner.NewRunner(options)
	if err != nil {
		gologger.Fatal().Msgf("Could not create runner: %s\n", err)
	}

	err = newRunner.Run(context.Background())
	if err != nil {
		// A run that delivered nothing because its sources failed has already
		// written the reason to stderr, where -silent cannot hide it; exiting here
		// keeps it to that one line.
		var reported *runner.ReportedError
		if errors.As(err, &reported) {
			os.Exit(1)
		}
		gologger.Fatal().Msgf("Could not run enumeration: %s\n", err)
	}
	// close the runner
	if newRunner != nil {
		newRunner.Close()
	}
}
