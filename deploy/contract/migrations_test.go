// SPDX-FileCopyrightText: 2026 Harbor Authors
// SPDX-License-Identifier: AGPL-3.0-only

package contract

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// Independent branches must not assign the same migration version to different
// changes: a database that applied one would silently omit the other at rollout.
func TestMigrationVersionsAreUnique(t *testing.T) {
	paths, err := filepath.Glob(filepath.Join("..", "..", "db", "migrations", "*.up.sql"))
	if err != nil {
		t.Fatal(err)
	}
	if len(paths) == 0 {
		t.Fatal("no migrations examined")
	}
	seen := map[string]string{}
	for _, path := range paths {
		name := filepath.Base(path)
		version, _, ok := strings.Cut(name, "_")
		if !ok {
			t.Fatalf("migration has no version prefix: %s", name)
		}
		if previous, exists := seen[version]; exists {
			t.Errorf("migration version %s is shared by %s and %s", version, previous, name)
		}
		seen[version] = name
	}
}

func TestRegionalRecoverySchemaContract(t *testing.T) {
	up, err := os.ReadFile(filepath.Join("..", "..", "db", "migrations", "0028_regional_recovery_sessions.up.sql"))
	if err != nil {
		t.Fatal(err)
	}
	down, err := os.ReadFile(filepath.Join("..", "..", "db", "migrations", "0028_regional_recovery_sessions.down.sql"))
	if err != nil {
		t.Fatal(err)
	}
	queries, err := os.ReadFile(filepath.Join("..", "..", "db", "queries", "account_recovery.sql"))
	if err != nil {
		t.Fatal(err)
	}
	for _, table := range []string{"account_security_state", "recovery_contacts", "recovery_requests", "recovery_request_contacts", "recovery_totp_steps", "recovery_attempt_budgets", "recovery_audit_events", "recovery_mail_deliveries", "business_recovery_eligibility", "account_token_bindings"} {
		if !strings.Contains(string(up), "CREATE TABLE "+table) {
			t.Errorf("migration does not create %s", table)
		}
		if !strings.Contains(string(down), "DROP TABLE IF EXISTS "+table) {
			t.Errorf("down migration does not remove %s", table)
		}
	}
	for _, required := range []string{"JOIN users u ON u.id = s.user_id AND u.region = s.region", "b.region=$3", "b.session_version=s.session_version", "r.policy_version=s.policy_version"} {
		if !strings.Contains(string(queries), required) {
			t.Errorf("regional recovery query contract missing %q", required)
		}
	}
}
