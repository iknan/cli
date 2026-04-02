package main

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"os"
	"strings"
	"time"
)

func main() {
	cfg, err := parseFlags(os.Args[1:])
	if err != nil {
		if errors.Is(err, flag.ErrHelp) {
			os.Exit(0)
		}
		exitf("invalid arguments: %v", err)
	}

	ctx, cancel := context.WithTimeout(context.Background(), cfg.Timeout)
	defer cancel()

	assets, answers, err := Scan(ctx, cfg)
	if err != nil {
		exitf("scan failed: %v", err)
	}

	if cfg.JSON {
		payload := struct {
			Services []Asset  `json:"services"`
			Answers  []string `json:"answers"`
		}{
			Services: assets,
			Answers:  answers,
		}
		enc := json.NewEncoder(os.Stdout)
		enc.SetIndent("", "  ")
		if err := enc.Encode(payload); err != nil {
			exitf("encode json: %v", err)
		}
		return
	}

	fmt.Print(FormatText(assets, answers))
}

func parseFlags(args []string) (Config, error) {
	fs := flag.NewFlagSet("mdnscli", flag.ContinueOnError)
	fs.SetOutput(os.Stderr)

	var cfg Config
	var cidrArg string
	var portArg string
	var timeout time.Duration

	fs.StringVar(&cidrArg, "cidr", "", "target CIDR or comma-separated CIDRs/IPs to keep")
	fs.StringVar(&portArg, "ports", "1-65535", "port ranges, e.g. 80,443,5000-6000")
	fs.DurationVar(&timeout, "timeout", 8*time.Second, "overall scan timeout")
	fs.BoolVar(&cfg.JSON, "json", false, "emit JSON instead of text")
	fs.BoolVar(&cfg.NoProbe, "no-probe", false, "disable active TCP banner probing")

	if err := fs.Parse(args); err != nil {
		return Config{}, err
	}
	if strings.TrimSpace(cidrArg) == "" {
		return Config{}, errors.New("missing required -cidr")
	}

	filters, err := ParseTargetFilters(cidrArg)
	if err != nil {
		return Config{}, err
	}
	ports, err := ParsePortRanges(portArg)
	if err != nil {
		return Config{}, err
	}

	cfg.Filters = filters
	cfg.Ports = ports
	cfg.Timeout = timeout
	return cfg, nil
}

func exitf(format string, args ...any) {
	fmt.Fprintf(os.Stderr, format+"\n", args...)
	os.Exit(1)
}
