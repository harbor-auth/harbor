package clients

import (
	"context"
	"crypto/tls"
	"fmt"
	"log/slog"
	"net"
	"os"

	"github.com/harbor-auth/harbor/internal/transporttls"
	"github.com/redis/go-redis/v9"
)

// ConnectRedis creates a Redis client from REDIS_URL. Returns (nil, nil) when
// REDIS_URL is unset — the caller falls back to in-memory dev scaffolds.
// This follows the same contract as ConnectDB: signal-context-aware,
// Ping-validated, and nil-safe for the no-Redis dev path.
func ConnectRedis(ctx context.Context, logger *slog.Logger) (*redis.Client, error) {
	url := os.Getenv("REDIS_URL")
	if url == "" {
		return nil, nil
	}
	opts, err := redis.ParseURL(url)
	if err != nil {
		return nil, fmt.Errorf("redis.ParseURL: %w", err)
	}
	if ca := os.Getenv("HARBOR_REDIS_CA_FILE"); ca != "" {
		host, _, err := net.SplitHostPort(opts.Addr)
		if err != nil || opts.Network != "tcp" {
			return nil, fmt.Errorf("redis hybrid TLS requires a TCP host and port")
		}
		roots, err := transporttls.PrivateRoots(ca)
		if err != nil {
			return nil, fmt.Errorf("redis TLS: %w", err)
		}
		opts.TLSConfig = &tls.Config{RootCAs: roots, ServerName: host}
		transporttls.RequireHybrid(opts.TLSConfig)
	}
	client := redis.NewClient(opts)
	if err := client.Ping(ctx).Err(); err != nil {
		_ = client.Close() //nolint:errcheck // Close error on failed ping is benign
		return nil, fmt.Errorf("redis ping: %w", err)
	}
	logger.Info("connected to redis")
	return client, nil
}
