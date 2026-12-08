// Package httpserver provides the small, shared HTTP wiring used by Harbor's
// binaries (harbor-hot, harbor-mgmt). Keeping it here means the cmd/ mains stay
// thin and the wiring is tested once.
package httpserver

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"log/slog"
	"net/http"
	"os"
	"path/filepath"
	"time"

	"github.com/harbor-auth/harbor/internal/transporttls"
)

// NewHealthMux returns a mux with a single liveness endpoint:
//
//	GET /healthz -> 200 "ok"
//
// It is deliberately tiny and dependency-free so both binaries can embed it and
// grow their own routes on top.
func NewHealthMux() *http.ServeMux {
	mux := http.NewServeMux()
	mux.HandleFunc("GET /healthz", func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "text/plain; charset=utf-8")
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte("ok"))
	})
	return mux
}

// Run starts an http.Server bound to addr serving h, and shuts it down
// gracefully when ctx is cancelled. It returns nil on a clean shutdown.
//
// Logging is structured (slog) and carries no PII, consistent with the
// observability rules in docs/DESIGN.md §6.5.
func Run(ctx context.Context, addr string, h http.Handler, logger *slog.Logger) error {
	// Timeouts blunt slow-client (Slowloris) attacks and stop leaked connections
	// from tying up the hot path (docs/DESIGN.md §6.5).
	srv := &http.Server{
		Addr:              addr,
		Handler:           WithRecovery(h, logger),
		ReadHeaderTimeout: 5 * time.Second,
		ReadTimeout:       15 * time.Second,
		WriteTimeout:      15 * time.Second,
		IdleTimeout:       60 * time.Second,
	}

	certDir := os.Getenv("HARBOR_SERVICE_TLS_DIR")
	if certDir != "" {
		tlsConfig, err := serviceTLSConfig(certDir, os.Getenv("HARBOR_PUBLIC_TLS_DIR"), os.Getenv("HARBOR_PUBLIC_TLS_NAME"))
		if err != nil {
			return err
		}
		srv.TLSConfig = tlsConfig
	}

	// Shut down gracefully when the context is cancelled. The goroutine also
	// exits if the server stops on its own (serveDone), so it never leaks.
	serveDone := make(chan struct{})
	shutdownDone := make(chan struct{})
	go func() {
		defer close(shutdownDone)
		select {
		case <-ctx.Done():
			shutdownCtx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
			defer cancel()
			// logger.Error is the terminal handling here (not a swallow, §1.11):
			// this goroutine has no caller to return the error to — Run has
			// already signalled completion on serveDone and is blocked on
			// shutdownDone, not waiting on this err.
			if err := srv.Shutdown(shutdownCtx); err != nil {
				logger.Error("graceful shutdown failed", "error", err)
			}
		case <-serveDone:
			// Server already stopped; nothing to shut down.
		}
	}()

	// Pre-bind signal race: if the context is already cancelled here (SIGINT
	// arrived between srv construction and ListenAndServe), ListenAndServe will
	// call Shutdown via the goroutine above and then return http.ErrServerClosed
	// — which Run swallows, returning nil. The caller (cmd/harbor-hot,
	// cmd/harbor-mgmt) then exits cleanly. This is the correct outcome: the
	// server was never fully bound, so a nil-return (not an error) is right.
	logger.Info("http server listening", "addr", addr)
	var err error
	if srv.TLSConfig == nil {
		err = srv.ListenAndServe()
	} else {
		err = srv.ListenAndServeTLS("", "")
	}
	close(serveDone)
	<-shutdownDone
	if err != nil && !errors.Is(err, http.ErrServerClosed) {
		return err
	}
	return nil
}

// serviceTLSConfig reads projected keys at handshake time so cert-manager
// renewals take effect without restarting the service.
func serviceTLSConfig(privateDir, publicDir, publicName string) (*tls.Config, error) {
	load := func(dir string) (*tls.Certificate, error) {
		cert, err := tls.LoadX509KeyPair(filepath.Join(dir, "tls.crt"), filepath.Join(dir, "tls.key"))
		if err != nil {
			return nil, err
		}
		return &cert, nil
	}
	if _, err := load(privateDir); err != nil {
		return nil, err
	}
	if publicDir != "" {
		if publicName == "" {
			return nil, errors.New("public TLS certificate requires HARBOR_PUBLIC_TLS_NAME")
		}
		cert, err := load(publicDir)
		if err != nil {
			return nil, err
		}
		leaf, err := x509.ParseCertificate(cert.Certificate[0])
		if err != nil {
			return nil, err
		}
		if err := leaf.VerifyHostname(publicName); err != nil {
			return nil, err
		}
	}
	cfg := &tls.Config{
		GetCertificate: func(hello *tls.ClientHelloInfo) (*tls.Certificate, error) {
			if publicDir != "" && hello.ServerName == publicName {
				return load(publicDir)
			}
			return load(privateDir)
		},
	}
	transporttls.RequireHybrid(cfg)
	return cfg, nil
}
