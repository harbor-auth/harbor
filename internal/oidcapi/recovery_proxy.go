package oidcapi

import (
	"errors"
	"net/http"
	"net/http/httputil"
	"net/url"
)

// NewRegionalRecoveryProxy forwards the public OIDC recovery contract to the
// configured regional management server. The shared credential is injected
// after removing any client supplied copy.
func NewRegionalRecoveryProxy(rawURL, token string) (http.Handler, error) {
	if token == "" {
		return nil, errors.New("regional recovery proxy credential is required")
	}
	target, err := url.Parse(rawURL)
	if err != nil || target.Scheme == "" || target.Host == "" || target.User != nil || target.Fragment != "" {
		return nil, errors.New("regional recovery management URL must be absolute")
	}
	proxy := &httputil.ReverseProxy{Rewrite: func(req *httputil.ProxyRequest) {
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
