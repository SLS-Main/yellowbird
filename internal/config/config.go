package config

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"mime"
	"net"
	"net/netip"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"time"

	"github.com/open-canary-platform/canary/internal/alerttemplate"
	"github.com/open-canary-platform/canary/internal/events"
)

const (
	CurrentVersion = 1
	MaxRemoteBytes = 1 << 20
)

var supportedServices = map[string]bool{
	"http": true, "https": true, "mysql": true, "mssql": true,
	"smb": true, "ftp": true, "ssh": true, "rdp": true,
}

type Config struct {
	ICMP         ICMPConfig         `json:"icmp"`
	Version      int                `json:"version"`
	Agent        AgentConfig        `json:"agent"`
	Orchestrator OrchestratorConfig `json:"orchestrator"`
	Alerts       AlertsConfig       `json:"alerts"`
	Services     []ServiceConfig    `json:"services"`
}

type ICMPConfig struct {
	Enabled       *bool        `json:"enabled,omitempty"`
	Threshold     int          `json:"threshold"`
	WindowSeconds int          `json:"window_seconds"`
	TrustedIPs    []netip.Addr `json:"trusted_ips,omitempty"`
}

func (c ICMPConfig) IsEnabled() bool { return c.Enabled == nil || *c.Enabled }

func defaultICMP() ICMPConfig { return ICMPConfig{Threshold: 3, WindowSeconds: 10} }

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
	ID            string            `json:"id"`
	Enabled       *bool             `json:"enabled,omitempty"`
	Type          string            `json:"type"`
	Listen        string            `json:"listen"`
	Banner        string            `json:"banner,omitempty"`
	Hostname      string            `json:"hostname,omitempty"`
	Files         []DecoyFile       `json:"files,omitempty"`
	Share         string            `json:"share,omitempty"`
	Page          *Page             `json:"page,omitempty"`
	TLSName       string            `json:"tls_name,omitempty"`
	ServerVersion string            `json:"server_version,omitempty"`
	RDPSecurity   string            `json:"rdp_security,omitempty"`
	Certificate   string            `json:"certificate,omitempty"`
	PrivateKey    string            `json:"private_key,omitempty"`
	Metadata      map[string]string `json:"metadata,omitempty"`
}

type AlertsConfig struct {
	Variables map[string]string    `json:"variables,omitempty"`
	Console   ConsoleAlertConfig   `json:"console"`
	File      FileAlertConfig      `json:"file"`
	Webhooks  []WebhookAlertConfig `json:"webhooks"`
}

type AlertFilter struct {
	Actions   []string `json:"actions,omitempty"`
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
	ICMP           *ICMPConfig     `json:"icmp,omitempty"`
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
	// Default before decoding: an explicit zero disables payload retention.
	c := Config{ICMP: defaultICMP(), Agent: AgentConfig{CaptureBytes: 512, MaxConnections: 256, MaxSpoolEvents: 10000}}
	dec := json.NewDecoder(bytes.NewReader(b))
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
	if len(b) > MaxRemoteBytes {
		return base, "", errors.New("remote configuration exceeds 1 MiB")
	}
	defaults := base.ICMP
	if defaults.Enabled != nil {
		enabled := *defaults.Enabled
		defaults.Enabled = &enabled
	}
	defaults.TrustedIPs = nil
	remote := RemoteConfig{ICMP: &defaults}
	dec := json.NewDecoder(bytes.NewReader(b))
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
	if remote.Services == nil {
		return base, "", errors.New("remote services array is required (use [] to disable all)")
	}
	for _, s := range remote.Services {
		if s.Certificate != "" || s.PrivateKey != "" {
			return base, "", errors.New("remote services cannot specify local certificate or key paths")
		}
	}
	// Always use the local bootstrap as the baseline, even after a restart.
	next := base
	next.Services = remote.Services
	if remote.ICMP != nil {
		next.ICMP = *remote.ICMP
		next.ICMP.TrustedIPs = append(next.ICMP.TrustedIPs, base.ICMP.TrustedIPs...)
		// A locally disabled monitor cannot be activated remotely.
		if !base.ICMP.IsEnabled() {
			next.ICMP.Enabled = base.ICMP.Enabled
		}
	}
	if remote.CaptureBytes != nil {
		if *remote.CaptureBytes > base.Agent.CaptureBytes {
			return base, "", errors.New("remote capture_bytes exceeds the local limit")
		}
		next.Agent.CaptureBytes = *remote.CaptureBytes
	}
	if remote.MaxConnections != nil {
		if *remote.MaxConnections > base.Agent.MaxConnections {
			return base, "", errors.New("remote max_connections exceeds the local limit")
		}
		next.Agent.MaxConnections = *remote.MaxConnections
	}
	if err := next.setDefaultsAndValidate(); err != nil {
		return base, "", err
	}
	return next, remote.Revision, nil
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
	if c.ICMP.Threshold < 2 || c.ICMP.Threshold > 1000 || c.ICMP.WindowSeconds < 2 || c.ICMP.WindowSeconds > 60 {
		return errors.New("icmp requires threshold 2–1000 and window_seconds 2–60")
	}
	if len(c.ICMP.TrustedIPs) > 64 {
		return errors.New("icmp.trusted_ips accepts up to 64 addresses")
	}
	for _, ip := range c.ICMP.TrustedIPs {
		if !ip.IsValid() || ip.Zone() != "" {
			return errors.New("invalid icmp.trusted_ips address")
		}
	}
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
	if c.Agent.CaptureBytes < 0 || c.Agent.CaptureBytes > 4096 {
		return errors.New("agent.capture_bytes must be between 0 and 4096")
	}
	if c.Agent.MaxConnections < 1 || c.Agent.MaxConnections > 10000 {
		return errors.New("agent.max_connections must be between 1 and 10000")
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
	if c.Orchestrator.URL != "" {
		if !validEndpoint(c.Orchestrator.URL, false) {
			return errors.New("orchestrator.url must be an HTTPS base URL without credentials, query or fragment")
		}
		if c.Orchestrator.ClientCertificate == "" && strings.TrimSpace(c.Orchestrator.Token) == "" {
			return errors.New("orchestrator requires a token or client certificate")
		}
		if c.Agent.ID == "." || c.Agent.ID == ".." || strings.ContainsAny(c.Agent.ID, `/\`) {
			return errors.New("agent.id must be a single URL path segment")
		}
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
		if err := s.validateDecoy(); err != nil {
			return fmt.Errorf("service %q: %w", s.ID, err)
		}
		if s.Banner != "" {
			switch s.Type {
			case "ssh", "ftp":
				if strings.ContainsAny(strings.TrimSuffix(s.Banner, "\r\n"), "\r\n\x00") {
					return fmt.Errorf("service %q banner must be one line", s.ID)
				}
			case "http", "https":
				if strings.ContainsAny(s.Banner, "\r\n\x00") {
					return fmt.Errorf("service %q has an invalid Server header", s.ID)
				}
			default:
				return fmt.Errorf("service %q does not support text banners", s.ID)
			}
		}
		_, port, err := net.SplitHostPort(s.Listen)
		if err != nil {
			return fmt.Errorf("service %q listen: %w", s.ID, err)
		}
		if n, err := strconv.ParseUint(port, 10, 16); err != nil || n == 0 {
			return fmt.Errorf("service %q requires a numeric port between 1 and 65535", s.ID)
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
		if s.Certificate != "" && s.Type != "https" {
			return fmt.Errorf("service %q certificates require https", s.ID)
		}
	}
	if c.Orchestrator.URL != "" {
		// Local routes may refer to services provisioned by a later revision.
		ids = nil
	}
	if err := c.validateAlerts(ids); err != nil {
		return err
	}
	return nil
}

var safeAlertID = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$`)
var headerName = regexp.MustCompile("^[!#$%&'*+.^_`|~0-9A-Za-z-]+$")

func validEndpoint(raw string, allowQuery bool) bool {
	u, err := url.Parse(raw)
	if err != nil || u.Scheme != "https" || u.Hostname() == "" || u.User != nil || strings.Contains(raw, "#") {
		return false
	}
	if port := u.Port(); port != "" {
		if n, err := strconv.ParseUint(port, 10, 16); err != nil || n == 0 {
			return false
		}
	}
	return allowQuery || (u.RawQuery == "" && !u.ForceQuery)
}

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
		if webhook.IsEnabled() && !validEndpoint(webhook.URL, true) {
			return fmt.Errorf("webhook %q requires an HTTPS URL without embedded credentials or fragment", webhook.ID)
		}
		if webhook.ContentType != "" {
			if _, _, err := mime.ParseMediaType(webhook.ContentType); err != nil || strings.ContainsAny(webhook.ContentType, "\r\n") {
				return fmt.Errorf("webhook %q has an invalid content_type", webhook.ID)
			}
		}
		if _, err := alerttemplate.Compile("webhook "+webhook.ID+" body", webhook.BodyTemplate, alerttemplate.DefaultJSON); err != nil {
			return err
		}
		for header, source := range webhook.Headers {
			if !headerName.MatchString(header) || strings.ContainsAny(source, "\r\n\x00") {
				return fmt.Errorf("webhook %q has an invalid header", webhook.ID)
			}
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
	for _, action := range filter.Actions {
		if events.ActionLabel(action) == "" {
			return fmt.Errorf("%s references unsupported action %q", field, action)
		}
	}
	for _, id := range filter.Services {
		if id == "" || (serviceIDs != nil && !serviceIDs[id]) {
			return fmt.Errorf("%s references unknown service %q", field, id)
		}
	}
	for _, protocol := range filter.Protocols {
		if !supportedServices[protocol] && protocol != "tcp" && protocol != "icmp" {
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
	return os.MkdirAll(c.Agent.DataDir, 0o700)
}
