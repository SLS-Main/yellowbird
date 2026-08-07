package config

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"time"

	"github.com/open-canary-platform/canary/internal/alerttemplate"
)

const CurrentVersion = 1

var supportedServices = map[string]bool{
	"http": true, "https": true, "mysql": true, "mssql": true,
	"smb": true, "ftp": true, "ssh": true, "rdp": true,
}

type Config struct {
	Version      int                `json:"version"`
	Agent        AgentConfig        `json:"agent"`
	Orchestrator OrchestratorConfig `json:"orchestrator"`
	Alerts       AlertsConfig       `json:"alerts"`
	Services     []ServiceConfig    `json:"services"`
}

type AgentConfig struct {
	ID              string        `json:"id"`
	DataDir         string        `json:"data_dir"`
	CaptureBytes    int           `json:"capture_bytes"`
	MaxConnections  int           `json:"max_connections"`
	MaxSpoolEvents  int           `json:"max_spool_events"`
	ShutdownTimeout time.Duration `json:"-"`
	Shutdown        string        `json:"shutdown_timeout"`
}

type OrchestratorConfig struct {
	URL                string        `json:"url"`
	Token              string        `json:"token"`
	CAFile             string        `json:"ca_file"`
	ClientCertificate  string        `json:"client_certificate"`
	ClientKey          string        `json:"client_key"`
	Heartbeat          string        `json:"heartbeat_interval"`
	ConfigPoll         string        `json:"config_poll_interval"`
	HeartbeatInterval  time.Duration `json:"-"`
	ConfigPollInterval time.Duration `json:"-"`
}

type ServiceConfig struct {
	ID          string            `json:"id"`
	Enabled     *bool             `json:"enabled,omitempty"`
	Type        string            `json:"type"`
	Listen      string            `json:"listen"`
	Banner      string            `json:"banner,omitempty"`
	Certificate string            `json:"certificate,omitempty"`
	PrivateKey  string            `json:"private_key,omitempty"`
	Metadata    map[string]string `json:"metadata,omitempty"`
}

type AlertsConfig struct {
	Variables map[string]string    `json:"variables,omitempty"`
	Console   ConsoleAlertConfig   `json:"console"`
	File      FileAlertConfig      `json:"file"`
	Webhooks  []WebhookAlertConfig `json:"webhooks"`
}

type AlertFilter struct {
	Services  []string `json:"services,omitempty"`
	Protocols []string `json:"protocols,omitempty"`
}

type ConsoleAlertConfig struct {
	Enabled  *bool       `json:"enabled,omitempty"`
	Filter   AlertFilter `json:"filter,omitempty"`
	Template string      `json:"template,omitempty"`
}

type FileAlertConfig struct {
	Enabled  *bool       `json:"enabled,omitempty"`
	Path     string      `json:"path,omitempty"`
	Filter   AlertFilter `json:"filter,omitempty"`
	Template string      `json:"template,omitempty"`
}

type WebhookAlertConfig struct {
	ID           string            `json:"id"`
	Enabled      *bool             `json:"enabled,omitempty"`
	URL          string            `json:"url"`
	Headers      map[string]string `json:"headers,omitempty"`
	Filter       AlertFilter       `json:"filter,omitempty"`
	BodyTemplate string            `json:"body_template,omitempty"`
	ContentType  string            `json:"content_type,omitempty"`
}

func (s ServiceConfig) IsEnabled() bool      { return s.Enabled == nil || *s.Enabled }
func (c ConsoleAlertConfig) IsEnabled() bool { return c.Enabled == nil || *c.Enabled }
func (c FileAlertConfig) IsEnabled() bool    { return c.Enabled != nil && *c.Enabled }
func (c WebhookAlertConfig) IsEnabled() bool { return c.Enabled == nil || *c.Enabled }

func (c Config) ActiveServices() []ServiceConfig {
	active := make([]ServiceConfig, 0, len(c.Services))
	for _, service := range c.Services {
		if service.IsEnabled() {
			active = append(active, service)
		}
	}
	return active
}

type RemoteConfig struct {
	Version        int             `json:"version"`
	Revision       string          `json:"revision"`
	CaptureBytes   *int            `json:"capture_bytes,omitempty"`
	MaxConnections *int            `json:"max_connections,omitempty"`
	Services       []ServiceConfig `json:"services"`
}

func Load(path string) (Config, error) {
	b, err := os.ReadFile(path)
	if err != nil {
		return Config{}, fmt.Errorf("read config: %w", err)
	}
	return Parse(b)
}

func Parse(b []byte) (Config, error) {
	var c Config
	dec := json.NewDecoder(strings.NewReader(string(b)))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&c); err != nil {
		return c, fmt.Errorf("decode config: %w", err)
	}
	if err := requireEOF(dec); err != nil {
		return c, err
	}
	if err := c.setDefaultsAndValidate(); err != nil {
		return c, err
	}
	return c, nil
}

func ParseRemote(b []byte, base Config) (Config, string, error) {
	var remote RemoteConfig
	dec := json.NewDecoder(strings.NewReader(string(b)))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&remote); err != nil {
		return base, "", fmt.Errorf("decode remote config: %w", err)
	}
	if err := requireEOF(dec); err != nil {
		return base, "", err
	}
	if remote.Version != CurrentVersion {
		return base, "", fmt.Errorf("unsupported remote config version %d", remote.Version)
	}
	if strings.TrimSpace(remote.Revision) == "" {
		return base, "", errors.New("remote config revision is required")
	}
	base.Services = remote.Services
	if remote.CaptureBytes != nil {
		base.Agent.CaptureBytes = *remote.CaptureBytes
	}
	if remote.MaxConnections != nil {
		base.Agent.MaxConnections = *remote.MaxConnections
	}
	if err := base.setDefaultsAndValidate(); err != nil {
		return base, "", err
	}
	return base, remote.Revision, nil
}

func requireEOF(dec *json.Decoder) error {
	var extra any
	if err := dec.Decode(&extra); err != io.EOF {
		if err == nil {
			return errors.New("configuration must contain exactly one JSON document")
		}
		return fmt.Errorf("decode trailing configuration data: %w", err)
	}
	return nil
}

func (c *Config) setDefaultsAndValidate() error {
	if c.Version == 0 {
		c.Version = CurrentVersion
	}
	if c.Version != CurrentVersion {
		return fmt.Errorf("unsupported config version %d", c.Version)
	}
	if strings.TrimSpace(c.Agent.ID) == "" {
		return errors.New("agent.id is required")
	}
	if c.Agent.DataDir == "" {
		c.Agent.DataDir = "/var/lib/canary"
	}
	if c.Agent.CaptureBytes == 0 {
		c.Agent.CaptureBytes = 512
	}
	if c.Agent.CaptureBytes < 0 || c.Agent.CaptureBytes > 4096 {
		return errors.New("agent.capture_bytes must be between 0 and 4096")
	}
	if c.Agent.MaxConnections == 0 {
		c.Agent.MaxConnections = 256
	}
	if c.Agent.MaxConnections < 1 || c.Agent.MaxConnections > 10000 {
		return errors.New("agent.max_connections must be between 1 and 10000")
	}
	if c.Agent.MaxSpoolEvents == 0 {
		c.Agent.MaxSpoolEvents = 10000
	}
	if c.Agent.MaxSpoolEvents < 1 || c.Agent.MaxSpoolEvents > 1000000 {
		return errors.New("agent.max_spool_events must be between 1 and 1000000")
	}
	var err error
	c.Agent.ShutdownTimeout, err = duration(c.Agent.Shutdown, 10*time.Second, "agent.shutdown_timeout")
	if err != nil {
		return err
	}
	c.Orchestrator.HeartbeatInterval, err = duration(c.Orchestrator.Heartbeat, 30*time.Second, "orchestrator.heartbeat_interval")
	if err != nil {
		return err
	}
	c.Orchestrator.ConfigPollInterval, err = duration(c.Orchestrator.ConfigPoll, 60*time.Second, "orchestrator.config_poll_interval")
	if err != nil {
		return err
	}
	if c.Orchestrator.URL != "" && !strings.HasPrefix(c.Orchestrator.URL, "https://") {
		return errors.New("orchestrator.url must use https")
	}
	if (c.Orchestrator.ClientCertificate == "") != (c.Orchestrator.ClientKey == "") {
		return errors.New("orchestrator client_certificate and client_key must be configured together")
	}
	if c.Alerts.File.IsEnabled() && c.Alerts.File.Path == "" {
		c.Alerts.File.Path = filepath.Join(c.Agent.DataDir, "alerts.jsonl")
	}
	ids, addresses := map[string]bool{}, map[string]bool{}
	for i, s := range c.Services {
		if s.ID == "" {
			return fmt.Errorf("services[%d].id is required", i)
		}
		if ids[s.ID] {
			return fmt.Errorf("duplicate service id %q", s.ID)
		}
		ids[s.ID] = true
		if !supportedServices[s.Type] {
			return fmt.Errorf("service %q has unsupported type %q", s.ID, s.Type)
		}
		if _, _, err := net.SplitHostPort(s.Listen); err != nil {
			return fmt.Errorf("service %q listen: %w", s.ID, err)
		}
		if s.IsEnabled() && addresses[s.Listen] {
			return fmt.Errorf("duplicate listen address %q", s.Listen)
		}
		if s.IsEnabled() {
			addresses[s.Listen] = true
		}
		if (s.Certificate == "") != (s.PrivateKey == "") {
			return fmt.Errorf("service %q certificate and private_key must be configured together", s.ID)
		}
	}
	if err := c.validateAlerts(ids); err != nil {
		return err
	}
	return nil
}

var safeAlertID = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$`)

func (c *Config) validateAlerts(serviceIDs map[string]bool) error {
	if _, err := alerttemplate.Compile("alerts.console", c.Alerts.Console.Template, alerttemplate.DefaultConsole); err != nil {
		return err
	}
	if _, err := alerttemplate.Compile("alerts.file", c.Alerts.File.Template, alerttemplate.DefaultJSON); err != nil {
		return err
	}
	if err := validateFilter("alerts.console.filter", c.Alerts.Console.Filter, serviceIDs); err != nil {
		return err
	}
	if err := validateFilter("alerts.file.filter", c.Alerts.File.Filter, serviceIDs); err != nil {
		return err
	}
	webhookIDs := map[string]bool{}
	for i, webhook := range c.Alerts.Webhooks {
		if !safeAlertID.MatchString(webhook.ID) {
			return fmt.Errorf("alerts.webhooks[%d].id must use letters, numbers, '.', '_' or '-'", i)
		}
		if webhookIDs[webhook.ID] {
			return fmt.Errorf("duplicate webhook id %q", webhook.ID)
		}
		webhookIDs[webhook.ID] = true
		if webhook.IsEnabled() {
			parsed, err := url.Parse(webhook.URL)
			if err != nil || parsed.Scheme != "https" || parsed.Host == "" {
				return fmt.Errorf("webhook %q URL must use https", webhook.ID)
			}
		}
		if _, err := alerttemplate.Compile("webhook "+webhook.ID+" body", webhook.BodyTemplate, alerttemplate.DefaultJSON); err != nil {
			return err
		}
		for header, source := range webhook.Headers {
			if _, err := alerttemplate.Compile("webhook "+webhook.ID+" header "+header, source, source); err != nil {
				return err
			}
		}
		if err := validateFilter(fmt.Sprintf("alerts.webhooks[%d].filter", i), webhook.Filter, serviceIDs); err != nil {
			return err
		}
	}
	return nil
}

func validateFilter(field string, filter AlertFilter, serviceIDs map[string]bool) error {
	for _, id := range filter.Services {
		if !serviceIDs[id] {
			return fmt.Errorf("%s references unknown service %q", field, id)
		}
	}
	for _, protocol := range filter.Protocols {
		if !supportedServices[protocol] {
			return fmt.Errorf("%s references unsupported protocol %q", field, protocol)
		}
	}
	return nil
}

func duration(value string, fallback time.Duration, field string) (time.Duration, error) {
	if value == "" {
		return fallback, nil
	}
	d, err := time.ParseDuration(value)
	if err != nil || d <= 0 {
		return 0, fmt.Errorf("%s must be a positive duration", field)
	}
	return d, nil
}

func (c Config) Prepare() error {
	for _, path := range []string{c.Agent.DataDir, filepath.Join(c.Agent.DataDir, "events")} {
		if err := os.MkdirAll(path, 0o700); err != nil {
			return fmt.Errorf("create %s: %w", path, err)
		}
	}
	return nil
}
