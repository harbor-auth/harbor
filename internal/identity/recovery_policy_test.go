package identity

import "testing"

func TestRecoveryPolicyFailsClosed(t *testing.T) {
	for _, tc := range []struct {
		policy          RecoveryPolicy
		business, valid bool
	}{
		{RecoveryPolicyEmail, false, true},
		{RecoveryPolicyEmail, true, false},
		{RecoveryPolicyProtected, false, true},
		{RecoveryPolicyProtected, true, true},
		{RecoveryPolicyBusinessTwoEmail, true, true},
		{RecoveryPolicyBusinessTwoEmail, false, false},
		{RecoveryPolicy("unknown"), false, false},
	} {
		err := ValidateRecoveryPolicy(tc.policy, tc.business)
		if (err == nil) != tc.valid {
			t.Errorf("ValidateRecoveryPolicy(%q,%v) error=%v", tc.policy, tc.business, err)
		}
	}
}

func TestRecoveryCodeVerifierIsBoundAndKeyed(t *testing.T) {
	key := make([]byte, 32)
	first, err := RecoveryCodeVerifier(key, "request", "contact", 3, "123456")
	if err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		req, contact string
		version      int64
		code         string
	}{
		{"request", "contact", 3, "123456"},
		{"other", "contact", 3, "123456"},
		{"request", "other", 3, "123456"},
		{"request", "contact", 4, "123456"},
		{"request", "contact", 3, "654321"},
	} {
		got, err := RecoveryCodeVerifier(key, tc.req, tc.contact, tc.version, tc.code)
		if err != nil {
			t.Fatal(err)
		}
		if RecoveryCodeMatches(first, got) != (tc.req == "request" && tc.contact == "contact" && tc.version == 3 && tc.code == "123456") {
			t.Errorf("unexpected verifier match for %+v", tc)
		}
	}
	otherKey := make([]byte, 32)
	otherKey[0] = 1
	other, err := RecoveryCodeVerifier(otherKey, "request", "contact", 3, "123456")
	if err != nil {
		t.Fatal(err)
	}
	if RecoveryCodeMatches(first, other) {
		t.Fatal("verifier unexpectedly matched under different key")
	}
}
