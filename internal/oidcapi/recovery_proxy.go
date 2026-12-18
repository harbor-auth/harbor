package oidcapi

import (
	"crypto/tls"
	"errors"
	"net"
	"net/http"
	"net/http/httputil"
	"net/url"
	"strings"
	"time"

	"github.com/harbor-auth/harbor/internal/transporttls"
)

type recoveryProxyTransport struct{ client *http.Client }

func (t recoveryProxyTransport) RoundTrip(req *http.Request) (*http.Response, error) {
	request := req.Clone(req.Context())
	request.RequestURI = ""
	return t.client.Do(request)
}

// NewRegionalRecoveryProxy forwards the public OIDC recovery contract to the
// configured regional management server. The shared credential is injected
// after removing any client supplied copy.
func NewRegionalRecoveryProxy(rawURL, token, caFile string) (http.Handler, error) {
	if token == "" {
		return nil, errors.New("regional recovery proxy credential is required")
	}
	target, err := url.Parse(rawURL)
	if err != nil || target.Scheme != "https" || target.Host == "" || target.Hostname() == "" || target.User != nil || target.Fragment != "" || target.RawQuery != "" || strings.Contains(rawURL, "#") {
		return nil, errors.New("regional recovery management URL must be an absolute HTTPS URL without credentials, query, or fragment")
	}
	if caFile == "" {
		return nil, errors.New("regional recovery private CA bundle is required")
	}
	roots, err := transporttls.PrivateRoots(caFile)
	if err != nil {
		return nil, err
	}
	tlsConfig := &tls.Config{RootCAs: roots, ServerName: target.Hostname()}
	transporttls.RequireHybrid(tlsConfig)
	transport := http.DefaultTransport.(*http.Transport).Clone()
	transport.Proxy = nil
	transport.TLSClientConfig = tlsConfig
	transport.DialContext = (&net.Dialer{Timeout: 3 * time.Second, KeepAlive: 30 * time.Second}).DialContext
	transport.TLSHandshakeTimeout = 5 * time.Second
	transport.ResponseHeaderTimeout = 10 * time.Second
	transport.IdleConnTimeout = 30 * time.Second
	client := &http.Client{
		Transport: transport,
		Timeout:   15 * time.Second,
		CheckRedirect: func(_ *http.Request, _ []*http.Request) error {
			return http.ErrUseLastResponse
		},
	}
	proxy := &httputil.ReverseProxy{Transport: recoveryProxyTransport{client: client}, Rewrite: func(req *httputil.ProxyRequest) {
		req.SetURL(target)
		// Keep the browser's host for the management service's Origin check.
		req.Out.Host = req.In.Host
		req.Out.Header.Del("X-Harbor-Recovery-Proxy")
		req.Out.Header.Set("X-Harbor-Recovery-Proxy", token)
	}}
	proxy.ErrorHandler = func(w http.ResponseWriter, _ *http.Request, _ error) {
		writeError(w, http.StatusServiceUnavailable, "service_unavailable", "recovery is unavailable")
	}
	return proxy, nil
}
