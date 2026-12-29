package main

import (
	"context"
	"crypto/tls"
	"flag"
	"fmt"
	"log/slog"
	"os"
	"os/signal"
	"strings"
	"syscall"

	"github.com/open-canary-platform/canary/internal/agent"
	"github.com/open-canary-platform/canary/internal/config"
	"github.com/open-canary-platform/canary/internal/orchestrator"
)

var version = "dev"

func main() {
	configPath := flag.String("config", "/etc/canary/config.json", "path to agent configuration")
	validate := flag.Bool("validate", false, "validate configuration and exit")
	expectedID := flag.String("expect-agent", "", "require this managed agent ID during upgrade validation")
	expectedOrigin := flag.String("expect-origin", "", "require this orchestrator URL during upgrade validation")
	showVersion := flag.Bool("version", false, "print version and exit")
	flag.Parse()
	if *showVersion {
		fmt.Println(version)
		return
	}

	cfg, err := config.Load(*configPath)
	if err != nil {
		fatal("configuration error", err)
	}
	if *expectedID != "" || *expectedOrigin != "" {
		if !*validate || *expectedID == "" || *expectedOrigin == "" || cfg.Agent.ID != *expectedID ||
			strings.TrimRight(cfg.Orchestrator.URL, "/") != *expectedOrigin || cfg.Orchestrator.Token == "" {
			fatal("upgrade refused", fmt.Errorf("configuration does not match this managed canary and dashboard"))
		}
	}
	if *validate {
		if err := validateTLS(cfg); err != nil {
			fatal("configuration error", err)
		}
		fmt.Println("configuration is valid")
		return
	}
	logger := slog.New(slog.NewJSONHandler(os.Stdout, &slog.HandlerOptions{Level: slog.LevelInfo}))
	runner, err := agent.New(cfg, version, logger)
	if err != nil {
		fatal("agent initialization failed", err)
	}
	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGTERM, syscall.SIGINT)
	defer stop()
	if err := runner.Run(ctx); err != nil {
		fatal("agent stopped with an error", err)
	}
}

// Check local trust material without opening sockets or creating state files.
func validateTLS(cfg config.Config) error {
	if cfg.Orchestrator.URL != "" {
		client, err := orchestrator.New(cfg)
		if err != nil {
			return err
		}
		client.Close()
	}
	for _, s := range cfg.ActiveServices() {
		if s.Certificate != "" {
			if _, err := tls.LoadX509KeyPair(s.Certificate, s.PrivateKey); err != nil {
				return fmt.Errorf("service %q: %w", s.ID, err)
			}
		}
	}
	return nil
}

func fatal(message string, err error) {
	fmt.Fprintf(os.Stderr, "%s: %v\n", message, err)
	os.Exit(1)
}
