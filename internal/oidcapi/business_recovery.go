package oidcapi

import (
	"context"
	"encoding/json"
	"net/http"
	"strconv"
	"strings"

	"github.com/harbor-auth/harbor/internal/gen/openapi"
	"github.com/harbor-auth/harbor/internal/oidc"
)

// BusinessEligibilityRecorder persists an authenticated business client's
// owner/onboarding assertion against a current regional token binding.
type BusinessEligibilityRecorder interface {
	RecordBusinessEligibility(ctx context.Context, tokenID, clientID, region string, ownerEligible bool) (bool, error)
	RecordVersionedBusinessDecision(ctx context.Context, tokenID, clientID, region, operation string, ownerEligible bool, version int64) (bool, error)
	BusinessApprovalExpired(ctx context.Context, tokenID, clientID, region string) (bool, error)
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
	operation := r.FormValue("operation")
	versionText := r.FormValue("decision_version")
	legacyRequest := operation == "" && versionText == ""
	if token == "" || err != nil {
		writeIntrospectInactive(w)
		return
	}
	// Legacy Core clients remain readable during staged rollout. They cannot
	// change a versioned decision because the legacy SQL path is insert-only.
	if operation == "" && versionText == "" {
		operation = "record"
	}
	if operation != "record" && operation != "invalidate" {
		writeIntrospectInactive(w)
		return
	}
	if !legacyRequest && versionText == "" {
		writeIntrospectInactive(w)
		return
	}
	version := int64(0)
	if versionText != "" {
		version, err = strconv.ParseInt(versionText, 10, 64)
		if err != nil || version < 1 || strings.HasPrefix(versionText, "+") || strings.TrimSpace(versionText) != versionText {
			writeIntrospectInactive(w)
			return
		}
	} else if operation == "invalidate" {
		writeIntrospectInactive(w)
		return
	}
	if operation == "invalidate" && eligible {
		writeIntrospectInactive(w)
		return
	}
	resp := s.introspector.Introspect(r.Context(), oidc.IntrospectRequest{Token: token, ClientID: creds.ClientID})
	tokenID, region := resp.Jti, ""
	if resp.Active && resp.ClientID == creds.ClientID && tokenID != "" {
		grant, found, grantErr := s.grants.FindGrantByPPID(r.Context(), resp.Sub, creds.ClientID)
		if grantErr != nil {
			writeIntrospectUnavailable(w)
			return
		}
		if !found || grant.UserID == "" || grant.Region == "" {
			writeIntrospectInactive(w)
			return
		}
		region = grant.Region
	} else if operation == "invalidate" && !legacyRequest {
		verifiedTokenID, verifiedRegion, valid, current, verifyErr := s.introspector.BusinessEligibilityToken(r.Context(), token, creds.ClientID)
		if verifyErr != nil {
			writeIntrospectUnavailable(w)
			return
		}
		if !valid {
			writeIntrospectInactive(w)
			return
		}
		tokenID, region = verifiedTokenID, verifiedRegion
		if !current {
			expired, statusErr := s.businessEligibility.BusinessApprovalExpired(r.Context(), tokenID, creds.ClientID, region)
			if statusErr != nil {
				writeIntrospectUnavailable(w)
				return
			}
			if expired {
				writeBusinessRecoveryGone(w)
				return
			}
			writeIntrospectInactive(w)
			return
		}
	} else {
		writeIntrospectInactive(w)
		return
	}
	var bound bool
	if legacyRequest {
		bound, err = s.businessEligibility.RecordBusinessEligibility(r.Context(), tokenID, creds.ClientID, region, eligible)
	} else {
		bound, err = s.businessEligibility.RecordVersionedBusinessDecision(r.Context(), tokenID, creds.ClientID, region, operation, eligible, version)
	}
	if err != nil {
		writeIntrospectUnavailable(w)
		return
	}
	if !bound {
		if operation == "invalidate" && !legacyRequest {
			expired, statusErr := s.businessEligibility.BusinessApprovalExpired(r.Context(), tokenID, creds.ClientID, region)
			if statusErr != nil {
				writeIntrospectUnavailable(w)
				return
			}
			if expired {
				writeBusinessRecoveryGone(w)
				return
			}
		}
		writeIntrospectInactive(w)
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

func writeBusinessRecoveryGone(w http.ResponseWriter) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(http.StatusGone)
	_ = json.NewEncoder(w).Encode(openapi.OAuthError{Error: "invalid_token", ErrorDescription: "the bound owner approval is already inactive"})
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
