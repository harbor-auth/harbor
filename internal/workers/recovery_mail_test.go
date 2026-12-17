package workers

import (
	"context"
	"errors"
	"testing"

	"github.com/harbor-auth/harbor/internal/recoverymail"
)

type capturedRecoveryMail struct {
	to, subject, body string
	called            bool
}

func (c *capturedRecoveryMail) SendMessage(_ context.Context, to, subject, body string) error {
	c.called = true
	c.to, c.subject, c.body = to, subject, body
	return nil
}

func TestEncryptedRecoveryMailDispatcherUsesRegionalPayload(t *testing.T) {
	key := []byte("0123456789abcdef0123456789abcdef")
	payload, err := recoverymail.Encrypt(key, "EU", recoverymail.Payload{
		To: "owner@example.test", Subject: "Harbor recovery alert", Body: "Request pending.",
	})
	if err != nil {
		t.Fatal(err)
	}
	capture := &capturedRecoveryMail{}
	dispatcher, err := NewEncryptedRecoveryMailDispatcher(key, capture)
	if err != nil {
		t.Fatal(err)
	}
	if err := dispatcher.DispatchRecoveryMail(context.Background(), "EU", payload); err != nil {
		t.Fatal(err)
	}
	if !capture.called || capture.to != "owner@example.test" || capture.subject != "Harbor recovery alert" || capture.body != "Request pending." {
		t.Fatalf("unexpected captured mail: %+v", capture)
	}
	if err := dispatcher.DispatchRecoveryMail(context.Background(), "US", payload); err == nil {
		t.Fatal("cross-region payload was accepted")
	}
}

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
