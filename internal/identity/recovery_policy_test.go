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

func TestCanRemoveRecoveryAuthenticator(t *testing.T) {
	for _, tc := range []struct {
		name                                    string
		policy                                  RecoveryPolicy
		enabled, hasActive, hasPrimary, hasCode bool
		want                                    bool
	}{
		{"email default", RecoveryPolicyEmail, false, true, true, false, true},
		{"no active factor", RecoveryPolicyProtected, true, false, false, false, true},
		{"protected with one usable saved code and verified email", RecoveryPolicyProtected, true, true, true, true, true},
		{"protected without saved code", RecoveryPolicyProtected, true, true, true, false, false},
		{"protected without verified email", RecoveryPolicyProtected, true, true, false, true, false},
		{"business two-email remains", RecoveryPolicyBusinessTwoEmail, true, true, false, false, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if got := CanRemoveRecoveryAuthenticator(tc.policy, tc.enabled, tc.hasActive, tc.hasPrimary, tc.hasCode); got != tc.want {
				t.Fatalf("CanRemoveRecoveryAuthenticator() = %v, want %v", got, tc.want)
			}
		})
	}
}

func TestCanRemoveRecoveryAuthenticatorFromBusinessProtection(t *testing.T) {
	for _, tc := range []struct {
		name                                              string
		policy                                            RecoveryPolicy
		businessProtected, enabled, hasActive, hasPrimary bool
		hasTwoEmail, hasSavedCode, hasSparePasskey        bool
		want                                              bool
	}{
		{"verified two-email backup", RecoveryPolicyBusinessTwoEmail, true, true, true, true, true, false, false, true},
		{"saved recovery code", RecoveryPolicyBusinessTwoEmail, true, true, true, true, false, true, false, true},
		{"spare passkey", RecoveryPolicyBusinessTwoEmail, true, true, true, true, false, false, true, true},
		{"authenticator is sole business backup", RecoveryPolicyBusinessTwoEmail, true, true, true, false, false, false, false, false},
		{"business recovery code without primary email is not enough", RecoveryPolicyBusinessTwoEmail, true, true, true, false, false, false, true, false},
		{"ordinary user is unaffected", RecoveryPolicyEmail, false, true, true, false, false, false, false, true},
		{"inactive authenticator is unaffected", RecoveryPolicyProtected, false, true, false, false, false, false, false, true},
		{"personal protected needs email and saved code", RecoveryPolicyProtected, false, true, true, true, false, true, false, true},
		{"unknown policy fails closed", RecoveryPolicy("unknown"), false, true, true, true, false, true, false, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if got := CanRemoveRecoveryAuthenticatorWithBusinessProtection(tc.policy, tc.businessProtected, tc.enabled, tc.hasActive, tc.hasPrimary, tc.hasTwoEmail, tc.hasSavedCode, tc.hasSparePasskey); got != tc.want {
				t.Fatalf("CanRemoveRecoveryAuthenticatorWithBusinessProtection() = %v, want %v", got, tc.want)
			}
		})
	}
}

func TestValidateRecoveryProofCombination(t *testing.T) {
	tests := []struct {
		name     string
		policy   RecoveryPolicy
		kinds    []RecoveryProofKind
		held     bool
		distinct bool
		wantErr  bool
	}{
		{"personal delayed email", RecoveryPolicyEmail, []RecoveryProofKind{RecoveryProofEmail}, true, false, false},
		{"personal email before hold", RecoveryPolicyEmail, []RecoveryProofKind{RecoveryProofEmail}, false, false, true},
		{"personal two-email bypass", RecoveryPolicyEmail, []RecoveryProofKind{RecoveryProofEmail, RecoveryProofEmail}, true, true, true},
		{"protected email and totp", RecoveryPolicyProtected, []RecoveryProofKind{RecoveryProofEmail, RecoveryProofTOTP}, false, false, false},
		{"protected totp and saved code", RecoveryPolicyProtected, []RecoveryProofKind{RecoveryProofTOTP, RecoveryProofSavedCode}, false, false, false},
		{"protected two email fail", RecoveryPolicyProtected, []RecoveryProofKind{RecoveryProofEmail, RecoveryProofEmail}, true, true, true},
		{"business single inbox fail", RecoveryPolicyBusinessTwoEmail, []RecoveryProofKind{RecoveryProofEmail}, true, false, true},
		{"business paired emails before hold", RecoveryPolicyBusinessTwoEmail, []RecoveryProofKind{RecoveryProofEmail, RecoveryProofEmail}, false, true, true},
		{"business paired emails need distinct contacts", RecoveryPolicyBusinessTwoEmail, []RecoveryProofKind{RecoveryProofEmail, RecoveryProofEmail}, true, false, true},
		{"business paired distinct emails", RecoveryPolicyBusinessTwoEmail, []RecoveryProofKind{RecoveryProofEmail, RecoveryProofEmail}, true, true, false},
		{"business mixed immediate pair", RecoveryPolicyBusinessTwoEmail, []RecoveryProofKind{RecoveryProofTOTP, RecoveryProofEmail}, false, false, false},
		{"same code kind fail", RecoveryPolicyProtected, []RecoveryProofKind{RecoveryProofSavedCode, RecoveryProofSavedCode}, false, false, true},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			err := ValidateRecoveryProofCombination(tc.policy, tc.kinds, tc.held, tc.distinct)
			if (err != nil) != tc.wantErr {
				t.Fatalf("ValidateRecoveryProofCombination() error=%v wantErr=%v", err, tc.wantErr)
			}
		})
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
