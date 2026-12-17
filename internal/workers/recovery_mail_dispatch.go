package workers

import (
	"context"
	"errors"

	"github.com/harbor-auth/harbor/internal/recoverymail"
)

type RecoveryMailSender interface {
	SendMessage(context.Context, string, string, string) error
}

type EncryptedRecoveryMailDispatcher struct {
	key    []byte
	sender RecoveryMailSender
}

func NewEncryptedRecoveryMailDispatcher(key []byte, sender RecoveryMailSender) (*EncryptedRecoveryMailDispatcher, error) {
	if len(key) != 32 || sender == nil {
		return nil, errors.New("workers: recovery mail dispatcher requires key and sender")
	}
	return &EncryptedRecoveryMailDispatcher{key: append([]byte(nil), key...), sender: sender}, nil
}

func (d *EncryptedRecoveryMailDispatcher) DispatchRecoveryMail(ctx context.Context, region string, encrypted []byte) error {
	message, err := recoverymail.Decrypt(d.key, region, encrypted)
	if err != nil {
		return errors.New("workers: recovery mail payload unavailable")
	}
	if err := d.sender.SendMessage(ctx, message.To, message.Subject, message.Body); err != nil {
		// Provider errors can contain recipient addresses or content.
		return errors.New("workers: recovery mail provider rejected message")
	}
	return nil
}

var _ RecoveryMailDispatcher = (*EncryptedRecoveryMailDispatcher)(nil)
