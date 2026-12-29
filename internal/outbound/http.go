// Package outbound defines the common transport policy for managed and
// standalone delivery. Never follow a redirect carrying alerts or credentials.
package outbound

import (
	"crypto/tls"
	"net/http"
	"time"
)

func Client(tlsConfig *tls.Config, timeout time.Duration) *http.Client {
	transport := http.DefaultTransport.(*http.Transport).Clone()
	transport.TLSClientConfig = tlsConfig
	transport.MaxResponseHeaderBytes = 64 << 10
	transport.MaxIdleConns = 4
	return &http.Client{
		Transport: transport, Timeout: timeout,
		CheckRedirect: func(*http.Request, []*http.Request) error {
			return http.ErrUseLastResponse
		},
	}
}
