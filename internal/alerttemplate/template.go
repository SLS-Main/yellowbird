package alerttemplate

import (
	"bytes"
	"encoding/json"
	"fmt"
	"net"
	"reflect"
	"strings"
	"text/template"
	"time"

	"github.com/open-canary-platform/canary/internal/events"
)

const (
	DefaultConsole = `{{ if eq .Protocol "icmp" }}{{ .ActionLabel }} from {{ .RemoteAddr }} to {{ .LocalAddr }} type={{ index .Metadata "icmp_type" }} requests={{ index .Metadata "icmp_count" }} duration={{ index .Metadata "icmp_duration_ms" }}ms{{ else }}` +
		`{{ upper .Protocol }} {{ .ActionLabel }}{{ if eq .Action "http_request" }} {{ index .Metadata "method" }} {{ index .Metadata "status" }}{{ end }}{{ with .DecoyPath }} {{ . }}{{ end }}{{ with .FileSize }} ({{ . }} bytes){{ end }} from {{ .RemoteAddr }} on {{ .ServiceID }}{{ with .Hostname }} ({{ . }}){{ end }}{{ with .Share }} share={{ . }}{{ end }}` +
		`{{ if eq .Action "port_scan" }} destination={{ .LocalAddr }} ports={{ index .Metadata "scan_ports" }} services={{ index .Metadata "scan_services" }} duration={{ index .Metadata "scan_duration_ms" }}ms{{ with index .Metadata "ping_before_scan_ms" }} reconnaissance: ping {{ . }}ms before scan{{ end }}{{ end }}{{ end }}`
	DefaultJSON = `{{ json . }}`
	maxTemplate = 64 << 10
	maxRendered = 1 << 20
)

type Event struct {
	ID          string            `json:"id"`
	AgentID     string            `json:"agent_id"`
	ServiceID   string            `json:"service_id"`
	Protocol    string            `json:"service"`
	OccurredAt  time.Time         `json:"occurred_at"`
	RemoteAddr  string            `json:"remote_addr"`
	RemoteIP    string            `json:"-"`
	RemotePort  string            `json:"-"`
	LocalAddr   string            `json:"local_addr"`
	Action      string            `json:"action"`
	ActionLabel string            `json:"-"`
	DecoyPath   string            `json:"-"`
	FileSize    string            `json:"-"`
	Hostname    string            `json:"-"`
	Share       string            `json:"-"`
	Payload     string            `json:"payload,omitempty"`
	Metadata    map[string]string `json:"metadata,omitempty"`
	Variables   map[string]string `json:"-"`
}

type Renderer struct{ template *template.Template }

func Compile(name, source, fallback string) (*Renderer, error) {
	if source == "" {
		source = fallback
	}
	if len(source) > maxTemplate {
		return nil, fmt.Errorf("%s template exceeds %d bytes", name, maxTemplate)
	}
	parsed, err := template.New(name).Option("missingkey=error").Funcs(functions()).Parse(source)
	if err != nil {
		return nil, fmt.Errorf("%s template: %w", name, err)
	}
	renderer := &Renderer{template: parsed}
	if _, err := renderer.Render(Event{Metadata: map[string]string{}, Variables: map[string]string{}}); err != nil {
		return nil, fmt.Errorf("%s template: %w", name, err)
	}
	return renderer, nil
}

type limitedBuffer struct{ bytes.Buffer }

func (b *limitedBuffer) Write(p []byte) (int, error) {
	if len(p) > maxRendered-b.Len() {
		return 0, fmt.Errorf("rendered alert exceeds %d bytes", maxRendered)
	}
	return b.Buffer.Write(p)
}

func (r *Renderer) Render(event Event) (string, error) {
	var output limitedBuffer
	if err := r.template.Execute(&output, event); err != nil {
		return "", err
	}
	return output.String(), nil
}

func FromEvent(event events.Event, variables map[string]string) Event {
	host, port, err := net.SplitHostPort(event.RemoteAddr)
	if err != nil {
		host = event.RemoteAddr
		port = ""
	}
	label := events.ActionLabel(event.Action)
	if label == "" {
		label = event.Action
	}
	return Event{ID: event.ID, AgentID: event.AgentID, ServiceID: event.ServiceID, Protocol: event.Service,
		OccurredAt: event.OccurredAt, RemoteAddr: event.RemoteAddr, RemoteIP: host, RemotePort: port,
		LocalAddr: event.LocalAddr, Action: event.Action, ActionLabel: label, DecoyPath: event.Metadata["decoy_path"],
		FileSize: event.Metadata["file_size"], Hostname: event.Metadata["decoy_hostname"], Share: event.Metadata["decoy_share"],
		Payload: event.Payload, Metadata: event.Metadata, Variables: variables}
}

func functions() template.FuncMap {
	return template.FuncMap{
		"json":    func(value any) (string, error) { encoded, err := json.Marshal(value); return string(encoded), err },
		"quote":   func(value string) (string, error) { encoded, err := json.Marshal(value); return string(encoded), err },
		"upper":   strings.ToUpper,
		"lower":   strings.ToLower,
		"join":    strings.Join,
		"default": defaultValue,
	}
}

func defaultValue(fallback string, value any) any {
	if value == nil {
		return fallback
	}
	v := reflect.ValueOf(value)
	switch v.Kind() {
	case reflect.String, reflect.Array, reflect.Slice, reflect.Map:
		if v.Len() == 0 {
			return fallback
		}
	case reflect.Pointer, reflect.Interface:
		if v.IsNil() {
			return fallback
		}
	}
	return value
}
