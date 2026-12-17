// Package workers contains retryable background delivery workers.
package workers

import (
	"context"
	"errors"
	"fmt"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5/pgtype"
	"github.com/jackc/pgx/v5/pgxpool"

	db "github.com/harbor-auth/harbor/internal/gen/db"
	"github.com/harbor-auth/harbor/internal/recoverymail"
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

type RecoveryMailScheduler interface {
	ScheduleDueRecoveryCodes(context.Context, string) error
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
	scheduler RecoveryMailScheduler
	region    string
	batchSize int32
}

func (w *RecoveryMailWorker) WithScheduler(scheduler RecoveryMailScheduler) *RecoveryMailWorker {
	w.scheduler = scheduler
	return w
}

func NewRecoveryMailWorker(store RecoveryMailStore, region string, batchSize int32) (*RecoveryMailWorker, error) {
	if store == nil || region == "" || batchSize < 1 {
		return nil, ErrRecoveryMailStoreUnavailable
	}
	return &RecoveryMailWorker{store: store, region: region, batchSize: batchSize}, nil
}

func (w *RecoveryMailWorker) RunOnce(ctx context.Context) error {
	if w.scheduler != nil {
		if err := w.scheduler.ScheduleDueRecoveryCodes(ctx, w.region); err != nil {
			return fmt.Errorf("workers: schedule due recovery codes: %w", err)
		}
	}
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

type recoveryMailCodeQuerier interface {
	QueueDueRecoveryCodes(context.Context, string) ([]db.QueueDueRecoveryCodesRow, error)
	GetRecoveryRequestForCodeMail(context.Context, db.GetRecoveryRequestForCodeMailParams) (db.RecoveryRequest, error)
	GetAcceptedRecoveryAlertPayload(context.Context, db.GetAcceptedRecoveryAlertPayloadParams) ([]byte, error)
	StoreRecoveryEmailCodeVerifier(context.Context, db.StoreRecoveryEmailCodeVerifierParams) (int64, error)
	QueueRecoveryMail(context.Context, db.QueueRecoveryMailParams) (int64, error)
	SetRecoveryMailPayload(context.Context, db.SetRecoveryMailPayloadParams) (int64, error)
}

// DBRecoveryMailCodeScheduler turns accepted alerts that have completed their
// 15-minute hold into durable, encrypted one-time code deliveries. All state
// changes for each destination commit together, so a failed enqueue cannot
// leave a verifier that the user never received.
type DBRecoveryMailCodeScheduler struct {
	pool *pgxpool.Pool
	key  []byte
}

func NewDBRecoveryMailCodeScheduler(pool *pgxpool.Pool, key []byte) (*DBRecoveryMailCodeScheduler, error) {
	if pool == nil || len(key) != 32 {
		return nil, errors.New("workers: recovery code scheduler requires database and 32-byte key")
	}
	return &DBRecoveryMailCodeScheduler{pool: pool, key: append([]byte(nil), key...)}, nil
}

func (s *DBRecoveryMailCodeScheduler) ScheduleDueRecoveryCodes(ctx context.Context, region string) error {
	if region == "" {
		return errors.New("workers: recovery code scheduler requires region")
	}
	rows, err := db.New(s.pool).QueueDueRecoveryCodes(ctx, region)
	if err != nil {
		return err
	}
	for _, due := range rows {
		if due.Region != region {
			return errors.New("workers: recovery code destination crossed region")
		}
		if err := s.scheduleOne(ctx, region, due); err != nil {
			return err
		}
	}
	return nil
}

func (s *DBRecoveryMailCodeScheduler) scheduleOne(ctx context.Context, region string, due db.QueueDueRecoveryCodesRow) error {
	tx, err := s.pool.Begin(ctx)
	if err != nil {
		return err
	}
	defer func() { _ = tx.Rollback(context.WithoutCancel(ctx)) }()
	q := db.New(tx)
	request, err := q.GetRecoveryRequestForCodeMail(ctx, db.GetRecoveryRequestForCodeMailParams{ID: due.RequestID, Region: region})
	if err != nil {
		return err
	}
	alert, err := q.GetAcceptedRecoveryAlertPayload(ctx, db.GetAcceptedRecoveryAlertPayloadParams{
		RequestID: due.RequestID, ContactID: due.ContactID, Region: region,
	})
	if err != nil {
		return err
	}
	alertMessage, err := recoverymail.Decrypt(s.key, region, alert)
	if err != nil {
		return errors.New("workers: accepted recovery alert payload unavailable")
	}
	code, err := recoverymail.GenerateCode()
	if err != nil {
		return err
	}
	requestID := uuid.UUID(request.ID.Bytes).String()
	contactID := uuid.UUID(due.ContactID.Bytes).String()
	verifier := recoverymail.CodeVerifier(s.key, region, requestID, contactID, request.PolicyVersion, code)
	stored, err := q.StoreRecoveryEmailCodeVerifier(ctx, db.StoreRecoveryEmailCodeVerifierParams{
		RequestID: due.RequestID, ContactID: due.ContactID, Region: region, CodeVerifier: verifier,
	})
	if err != nil {
		return err
	}
	if stored != 1 {
		return tx.Rollback(ctx)
	}
	body := "Your Harbor recovery code is: " + code + "\n\nIt expires in 10 minutes. Enter it in the same browser where you started recovery. This code cannot sign in to your account.\n"
	if request.PolicyVersion > 0 {
		body += "If you requested recovery, keep this message. If not, use the cancellation link in the earlier alert.\n"
	}
	payload, err := recoverymail.Encrypt(s.key, region, recoverymail.Payload{
		To: alertMessage.To, Subject: "Harbor recovery code", Body: body,
	})
	if err != nil {
		return err
	}
	mailID := uuid.New()
	queued, err := q.QueueRecoveryMail(ctx, db.QueueRecoveryMailParams{
		ID: pgtype.UUID{Bytes: mailID, Valid: true}, RequestID: due.RequestID, ContactID: due.ContactID,
		MessageKind: "code", IdempotencyKey: uuid.NewString(), Region: region,
	})
	if err != nil {
		return err
	}
	if queued != 1 {
		return errors.New("workers: recovery code delivery was not queued")
	}
	updated, err := q.SetRecoveryMailPayload(ctx, db.SetRecoveryMailPayloadParams{
		PayloadEncrypted: payload, ID: pgtype.UUID{Bytes: mailID, Valid: true}, Region: region,
	})
	if err != nil {
		return err
	}
	if updated != 1 {
		return errors.New("workers: recovery code payload was not persisted")
	}
	return tx.Commit(ctx)
}

var _ RecoveryMailScheduler = (*DBRecoveryMailCodeScheduler)(nil)
