package oidcapi

import (
	"context"
	"encoding/json"
	"net/http"
	"strconv"

	"github.com/harbor-auth/harbor/internal/gen/openapi"
	"github.com/harbor-auth/harbor/internal/oidc"
)

// BusinessEligibilityRecorder persists an authenticated business client's
// owner/onboarding assertion against a current regional token binding.
type BusinessEligibilityRecorder interface {
	RecordBusinessEligibility(ctx context.Context, tokenID, clientID, region string, ownerEligible bool) (bool, error)
}

// PostBusinessRecoveryEligibility records owner eligibility only for an active
// access token issued to the configured confidential business client.
func (s *Server) PostBusinessRecoveryEligibility(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("Pragma", "no-cache")
	creds, ok := parseBasicAuth(r)
	if !ok || s.svc == nil {
		writeIntrospectUnauthorized(w, "client authentication required")
		return
	}
	if s.businessClientID == "" || creds.ClientID != s.businessClientID {
		writeIntrospectUnauthorized(w, "business client authentication required")
		return
	}
	if _, valid := s.svc.AuthenticateClient(r.Context(), creds.ClientID, oidc.ClientAuthSecretBasic, creds.ClientSecret); !valid {
		writeIntrospectUnauthorized(w, "client authentication failed")
		return
	}
	if s.introspector == nil || s.grants == nil || s.businessEligibility == nil {
		writeIntrospectUnavailable(w)
		return
	}
	if err := r.ParseForm(); err != nil {
		writeIntrospectInactive(w)
		return
	}
	token := r.FormValue("token")
	eligible, err := strconv.ParseBool(r.FormValue("owner_eligible"))
	if token == "" || err != nil {
		writeIntrospectInactive(w)
		return
	}
	resp := s.introspector.Introspect(r.Context(), oidc.IntrospectRequest{Token: token, ClientID: creds.ClientID})
	if !resp.Active || resp.ClientID != creds.ClientID || resp.Jti == "" {
		writeIntrospectInactive(w)
		return
	}
	grant, found, err := s.grants.FindGrantByPPID(r.Context(), resp.Sub, creds.ClientID)
	if err != nil {
		writeIntrospectUnavailable(w)
		return
	}
	if !found || grant.UserID == "" || grant.Region == "" {
		writeIntrospectInactive(w)
		return
	}
	bound, err := s.businessEligibility.RecordBusinessEligibility(r.Context(), resp.Jti, creds.ClientID, grant.Region, eligible)
	if err != nil {
		writeIntrospectUnavailable(w)
		return
	}
	if !bound {
		writeIntrospectInactive(w)
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

func writeIntrospectInactive(w http.ResponseWriter) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(http.StatusBadRequest)
	_ = json.NewEncoder(w).Encode(openapi.OAuthError{Error: "invalid_token", ErrorDescription: "token is invalid or no longer current"})
}

func writeIntrospectUnavailable(w http.ResponseWriter) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(http.StatusServiceUnavailable)
	_ = json.NewEncoder(w).Encode(openapi.OAuthError{Error: "temporarily_unavailable", ErrorDescription: "regional account state is unavailable"})
}
