// Package workers contains retryable background delivery workers.
package workers

import (
	"context"
	"errors"
	"fmt"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5/pgtype"

	db "github.com/harbor-auth/harbor/internal/gen/db"
)

var ErrRecoveryMailStoreUnavailable = errors.New("workers: recovery mail store unavailable")

// RecoveryMail is a delivery instruction with no plaintext code, address, or
// cancel token in its identifier. Payload resolution and secret decryption
// happen within the region-pinned store implementation.
type RecoveryMail struct {
	ID               string
	Region           string
	PayloadEncrypted []byte
}

// RecoveryMailStore atomically claims due jobs and records provider
// acceptance. Claim implementations must use durable leases/row locks so
// separate worker replicas cannot process the same job concurrently.
type RecoveryMailStore interface {
	ClaimRecoveryMail(context.Context, string, int32) ([]RecoveryMail, error)
	DeliverRecoveryMail(context.Context, RecoveryMail) error
	MarkRecoveryMailAccepted(context.Context, string, string) error
}

type recoveryMailQuerier interface {
	ClaimRecoveryMail(context.Context, db.ClaimRecoveryMailParams) ([]db.RecoveryMailDelivery, error)
	MarkRecoveryMailAccepted(context.Context, db.MarkRecoveryMailAcceptedParams) (int64, error)
}

// RecoveryMailDispatcher decrypts the region-bound payload and sends it via
// the configured mail provider. The encrypted payload remains opaque to the
// worker orchestration layer.
type RecoveryMailDispatcher interface {
	DispatchRecoveryMail(context.Context, string, []byte) error
}

// DBRecoveryMailStore connects durable sqlc jobs to a dispatcher. It does not
// log job identifiers or encrypted payloads.
type DBRecoveryMailStore struct {
	q          recoveryMailQuerier
	dispatcher RecoveryMailDispatcher
}

func NewDBRecoveryMailStore(q recoveryMailQuerier, dispatcher RecoveryMailDispatcher) (*DBRecoveryMailStore, error) {
	if q == nil || dispatcher == nil {
		return nil, ErrRecoveryMailStoreUnavailable
	}
	return &DBRecoveryMailStore{q: q, dispatcher: dispatcher}, nil
}

func (s *DBRecoveryMailStore) ClaimRecoveryMail(ctx context.Context, region string, batchSize int32) ([]RecoveryMail, error) {
	rows, err := s.q.ClaimRecoveryMail(ctx, db.ClaimRecoveryMailParams{Region: region, BatchSize: batchSize})
	if err != nil {
		return nil, err
	}
	jobs := make([]RecoveryMail, 0, len(rows))
	for _, row := range rows {
		jobs = append(jobs, RecoveryMail{ID: uuid.UUID(row.ID.Bytes).String(), Region: row.Region, PayloadEncrypted: row.PayloadEncrypted})
	}
	return jobs, nil
}

func (s *DBRecoveryMailStore) DeliverRecoveryMail(ctx context.Context, job RecoveryMail) error {
	if len(job.PayloadEncrypted) == 0 {
		return errors.New("workers: recovery mail payload unavailable")
	}
	return s.dispatcher.DispatchRecoveryMail(ctx, job.Region, job.PayloadEncrypted)
}

func (s *DBRecoveryMailStore) MarkRecoveryMailAccepted(ctx context.Context, id, region string) error {
	parsed, err := uuid.Parse(id)
	if err != nil {
		return errors.New("workers: invalid recovery mail identifier")
	}
	rows, err := s.q.MarkRecoveryMailAccepted(ctx, db.MarkRecoveryMailAcceptedParams{ID: pgtype.UUID{Bytes: parsed, Valid: true}, Region: region})
	if err != nil {
		return err
	}
	if rows != 1 {
		return errors.New("workers: recovery mail acceptance was not recorded")
	}
	return nil
}

// RecoveryMailWorker delivers a batch. Failed delivery leaves the durable job
// unaccepted; the store's retry schedule makes it available later. A successful
// send is acknowledged only after the provider has accepted it.
type RecoveryMailWorker struct {
	store     RecoveryMailStore
	region    string
	batchSize int32
}

func NewRecoveryMailWorker(store RecoveryMailStore, region string, batchSize int32) (*RecoveryMailWorker, error) {
	if store == nil || region == "" || batchSize < 1 {
		return nil, ErrRecoveryMailStoreUnavailable
	}
	return &RecoveryMailWorker{store: store, region: region, batchSize: batchSize}, nil
}

func (w *RecoveryMailWorker) RunOnce(ctx context.Context) error {
	jobs, err := w.store.ClaimRecoveryMail(ctx, w.region, w.batchSize)
	if err != nil {
		return fmt.Errorf("workers: claim recovery mail: %w", err)
	}
	var failures []error
	for _, job := range jobs {
		if job.ID == "" || job.Region != w.region {
			failures = append(failures, errors.New("workers: invalid recovery mail claim"))
			continue
		}
		if err := w.store.DeliverRecoveryMail(ctx, job); err != nil {
			// Do not include job IDs, destinations, or provider payload in errors.
			_ = err // The provider error may contain recipient or message data.
			failures = append(failures, errors.New("workers: recovery mail delivery failed"))
			continue
		}
		if err := w.store.MarkRecoveryMailAccepted(ctx, job.ID, w.region); err != nil {
			failures = append(failures, fmt.Errorf("workers: acknowledge recovery mail: %w", err))
		}
	}
	return errors.Join(failures...)
}
