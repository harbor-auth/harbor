package workers

import (
	"context"
	"errors"
	"testing"
)

type recoveryMailFake struct {
	jobs                            []RecoveryMail
	claimErr, deliverErr, acceptErr error
	delivered, accepted             int
}

func (f *recoveryMailFake) ClaimRecoveryMail(context.Context, string, int32) ([]RecoveryMail, error) {
	return f.jobs, f.claimErr
}
func (f *recoveryMailFake) DeliverRecoveryMail(context.Context, RecoveryMail) error {
	f.delivered++
	return f.deliverErr
}
func (f *recoveryMailFake) MarkRecoveryMailAccepted(context.Context, string, string) error {
	f.accepted++
	return f.acceptErr
}

func TestRecoveryMailWorkerAcknowledgesOnlyProviderAcceptance(t *testing.T) {
	f := &recoveryMailFake{jobs: []RecoveryMail{{ID: "job", Region: "eu"}}, deliverErr: errors.New("offline")}
	w, err := NewRecoveryMailWorker(f, "eu", 10)
	if err != nil {
		t.Fatal(err)
	}
	if err := w.RunOnce(context.Background()); err == nil {
		t.Fatal("expected delivery failure")
	}
	if f.delivered != 1 || f.accepted != 0 {
		t.Fatalf("delivered=%d accepted=%d", f.delivered, f.accepted)
	}
	f.deliverErr = nil
	if err := w.RunOnce(context.Background()); err != nil {
		t.Fatal(err)
	}
	if f.accepted != 1 {
		t.Fatalf("accepted=%d, want 1", f.accepted)
	}
}

func TestRecoveryMailWorkerRejectsCrossRegionClaim(t *testing.T) {
	f := &recoveryMailFake{jobs: []RecoveryMail{{ID: "job", Region: "us"}}}
	w, err := NewRecoveryMailWorker(f, "eu", 1)
	if err != nil {
		t.Fatal(err)
	}
	if err := w.RunOnce(context.Background()); err == nil {
		t.Fatal("expected cross-region claim rejection")
	}
	if f.delivered != 0 || f.accepted != 0 {
		t.Fatal("cross-region job was processed")
	}
}
