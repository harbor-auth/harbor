package bff

import (
	"context"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"
)

func TestMiddleware_NoCookie(t *testing.T) {
	store := NewInMemoryBFFSessionStore()
	middleware := Middleware(store)

	var gotUserID string
	handler := middleware(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotUserID = UserIDFromContext(r.Context())
		w.WriteHeader(http.StatusOK)
	}))

	req := httptest.NewRequest(http.MethodGet, "/", nil)
	rec := httptest.NewRecorder()

	handler.ServeHTTP(rec, req)

	if rec.Code != http.StatusOK {
		t.Errorf("status = %d, want %d", rec.Code, http.StatusOK)
	}
	if gotUserID != "" {
		t.Errorf("userID = %q, want empty (no cookie)", gotUserID)
	}
}

func TestMiddleware_SessionNotFound(t *testing.T) {
	store := NewInMemoryBFFSessionStore()
	middleware := Middleware(store)

	var gotUserID string
	handler := middleware(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotUserID = UserIDFromContext(r.Context())
		w.WriteHeader(http.StatusOK)
	}))

	req := httptest.NewRequest(http.MethodGet, "/", nil)
	req.AddCookie(&http.Cookie{Name: CookieName, Value: "nonexistent-session"})
	rec := httptest.NewRecorder()

	handler.ServeHTTP(rec, req)

	if rec.Code != http.StatusOK {
		t.Errorf("status = %d, want %d", rec.Code, http.StatusOK)
	}
	if gotUserID != "" {
		t.Errorf("userID = %q, want empty (session not found)", gotUserID)
	}
}

func TestMiddleware_SessionWithoutUserID(t *testing.T) {
	store := NewInMemoryBFFSessionStore()
	ctx := context.Background()

	// Create a session without a user ID (passkey ceremony not completed)
	record := BFFSessionRecord{
		RequestID: "req-123",
		State:     "state-abc",
		ExpiresAt: time.Now().Add(5 * time.Minute),
		// UserID is empty
	}
	if err := store.Create(ctx, record); err != nil {
		t.Fatalf("Create failed: %v", err)
	}

	middleware := Middleware(store)

	var gotUserID string
	handler := middleware(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotUserID = UserIDFromContext(r.Context())
		w.WriteHeader(http.StatusOK)
	}))

	req := httptest.NewRequest(http.MethodGet, "/", nil)
	req.AddCookie(&http.Cookie{Name: CookieName, Value: "req-123"})
	rec := httptest.NewRecorder()

	handler.ServeHTTP(rec, req)

	if rec.Code != http.StatusOK {
		t.Errorf("status = %d, want %d", rec.Code, http.StatusOK)
	}
	if gotUserID != "" {
		t.Errorf("userID = %q, want empty (no user in session)", gotUserID)
	}
}

func TestMiddleware_SessionWithUserID(t *testing.T) {
	store := NewInMemoryBFFSessionStore()
	ctx := context.Background()

	// Create a session with a user ID (passkey ceremony completed)
	record := BFFSessionRecord{
		RequestID: "req-456",
		State:     "state-xyz",
		UserID:    "user-789",
		ExpiresAt: time.Now().Add(5 * time.Minute),
	}
	if err := store.Create(ctx, record); err != nil {
		t.Fatalf("Create failed: %v", err)
	}

	middleware := Middleware(store)

	var gotUserID string
	handler := middleware(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotUserID = UserIDFromContext(r.Context())
		w.WriteHeader(http.StatusOK)
	}))

	req := httptest.NewRequest(http.MethodGet, "/", nil)
	req.AddCookie(&http.Cookie{Name: CookieName, Value: "req-456"})
	rec := httptest.NewRecorder()

	handler.ServeHTTP(rec, req)

	if rec.Code != http.StatusOK {
		t.Errorf("status = %d, want %d", rec.Code, http.StatusOK)
	}
	if gotUserID != "user-789" {
		t.Errorf("userID = %q, want %q", gotUserID, "user-789")
	}
}

func TestMiddleware_CarriesRecoveryEnrollmentPurpose(t *testing.T) {
	store := NewInMemoryBFFSessionStore()
	if err := store.Create(context.Background(), BFFSessionRecord{
		RequestID: "recovery-session", UserID: "user-1", RecoveryEnrollment: true,
		SessionScope: SessionScopeEnrollmentOnly, ExpiresAt: time.Now().Add(time.Minute),
	}); err != nil {
		t.Fatalf("Create: %v", err)
	}
	var got bool
	h := Middleware(store)(http.HandlerFunc(func(_ http.ResponseWriter, r *http.Request) {
		got = RecoveryEnrollmentFromContext(r.Context())
	}))
	req := httptest.NewRequest(http.MethodPost, "/recovery/acknowledge", nil)
	req.AddCookie(&http.Cookie{Name: CookieName, Value: "recovery-session"})
	h.ServeHTTP(httptest.NewRecorder(), req)
	if !got {
		t.Fatal("recovery enrollment purpose was lost when loading the BFF session")
	}
}

func TestMiddleware_ExpiredSession(t *testing.T) {
	store := NewInMemoryBFFSessionStore()
	ctx := context.Background()

	// Set a fixed "now" in the past so the session is already expired
	pastTime := time.Date(2024, 1, 1, 0, 0, 0, 0, time.UTC)
	store.now = func() time.Time { return pastTime }

	record := BFFSessionRecord{
		RequestID: "req-expired",
		UserID:    "user-should-not-see",
		ExpiresAt: pastTime.Add(-1 * time.Minute), // already expired
	}
	if err := store.Create(ctx, record); err != nil {
		t.Fatalf("Create failed: %v", err)
	}

	middleware := Middleware(store)

	var gotUserID string
	handler := middleware(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotUserID = UserIDFromContext(r.Context())
		w.WriteHeader(http.StatusOK)
	}))

	req := httptest.NewRequest(http.MethodGet, "/", nil)
	req.AddCookie(&http.Cookie{Name: CookieName, Value: "req-expired"})
	rec := httptest.NewRecorder()

	handler.ServeHTTP(rec, req)

	if rec.Code != http.StatusOK {
		t.Errorf("status = %d, want %d", rec.Code, http.StatusOK)
	}
	if gotUserID != "" {
		t.Errorf("userID = %q, want empty (session expired)", gotUserID)
	}
}

func TestMiddleware_SessionWithRecoveryRequired(t *testing.T) {
	store := NewInMemoryBFFSessionStore()
	ctx := context.Background()

	// Create a session and set user with recovery required
	record := BFFSessionRecord{
		RequestID: "req-recovery",
		ExpiresAt: time.Now().Add(5 * time.Minute),
	}
	if err := store.Create(ctx, record); err != nil {
		t.Fatalf("Create failed: %v", err)
	}
	if err := store.SetUserWithRecoveryStatus(ctx, "req-recovery", "user-recovery", true); err != nil {
		t.Fatalf("SetUserWithRecoveryStatus failed: %v", err)
	}

	middleware := Middleware(store)

	var gotUserID string
	var gotScope SessionScope
	var gotRecoveryRequired bool
	handler := middleware(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotUserID = UserIDFromContext(r.Context())
		gotScope = SessionScopeFromContext(r.Context())
		gotRecoveryRequired = RecoveryRequiredFromContext(r.Context())
		w.WriteHeader(http.StatusOK)
	}))

	req := httptest.NewRequest(http.MethodGet, "/", nil)
	req.AddCookie(&http.Cookie{Name: CookieName, Value: "req-recovery"})
	rec := httptest.NewRecorder()

	handler.ServeHTTP(rec, req)

	if rec.Code != http.StatusOK {
		t.Errorf("status = %d, want %d", rec.Code, http.StatusOK)
	}
	if gotUserID != "user-recovery" {
		t.Errorf("userID = %q, want %q", gotUserID, "user-recovery")
	}
	if gotScope != SessionScopeEnrollmentOnly {
		t.Errorf("scope = %q, want %q", gotScope, SessionScopeEnrollmentOnly)
	}
	if !gotRecoveryRequired {
		t.Error("recoveryRequired = false, want true")
	}
}

func TestRequireFullScope_AllowsFullScope(t *testing.T) {
	handler := RequireFullScope(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
	}))

	req := httptest.NewRequest(http.MethodGet, "/", nil)
	// Add full scope to context
	ctx := ContextWithSessionScope(req.Context(), SessionScopeFull)
	req = req.WithContext(ctx)
	rec := httptest.NewRecorder()

	handler.ServeHTTP(rec, req)

	if rec.Code != http.StatusOK {
		t.Errorf("status = %d, want %d", rec.Code, http.StatusOK)
	}
}

func TestRequireFullScope_DeniesEnrollmentOnlyScope(t *testing.T) {
	handler := RequireFullScope(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
	}))

	req := httptest.NewRequest(http.MethodGet, "/", nil)
	// Add enrollment-only scope to context
	ctx := ContextWithSessionScope(req.Context(), SessionScopeEnrollmentOnly)
	req = req.WithContext(ctx)
	rec := httptest.NewRecorder()

	handler.ServeHTTP(rec, req)

	if rec.Code != http.StatusForbidden {
		t.Errorf("status = %d, want %d", rec.Code, http.StatusForbidden)
	}
}

func TestRequireFullScope_DefaultsToFullScope(t *testing.T) {
	handler := RequireFullScope(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
	}))

	req := httptest.NewRequest(http.MethodGet, "/", nil)
	// No scope in context - should default to full and allow
	rec := httptest.NewRecorder()

	handler.ServeHTTP(rec, req)

	if rec.Code != http.StatusOK {
		t.Errorf("status = %d, want %d (default scope should be full)", rec.Code, http.StatusOK)
	}
}

func TestSessionScopeFromContext_Default(t *testing.T) {
	ctx := context.Background()
	got := SessionScopeFromContext(ctx)
	if got != SessionScopeFull {
		t.Errorf("SessionScopeFromContext(empty) = %q, want %q", got, SessionScopeFull)
	}
}

func TestRecoveryRequiredFromContext_Default(t *testing.T) {
	ctx := context.Background()
	got := RecoveryRequiredFromContext(ctx)
	if got {
		t.Error("RecoveryRequiredFromContext(empty) = true, want false")
	}
}
