package db

import (
	"strings"
	"testing"
)

func TestConsumeRecoveryCodeAllowsLastUnusedCode(t *testing.T) {
	if strings.Contains(consumeRecoveryCode, "count(*) FROM recovery_codes") {
		t.Fatal("consumption must not depend on remaining recovery-code count")
	}
	if !strings.Contains(consumeRecoveryCode, "recovery_codes.used_at IS NULL") {
		t.Fatal("consumption must remain an atomic one-time update")
	}
}
