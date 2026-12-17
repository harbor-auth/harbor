package mgmtapi

import (
	"net/http/httptest"
	"testing"
)

func TestOwnerSettingsMutationRequiresSameOrigin(t *testing.T) {
	s := &Server{ownerRecovery: &RegionalRecoveryProtocol{}}
	cases := []struct {
		name      string
		origin    string
		fetchSite string
		wantAllow bool
	}{
		{name: "same origin fetch metadata", origin: "https://harbor.example", fetchSite: "same-origin", wantAllow: true},
		{name: "same origin origin header", origin: "https://harbor.example", wantAllow: true},
		{name: "sibling site origin", origin: "https://evil.harbor.example", fetchSite: "same-site"},
		{name: "missing origin metadata"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			r := httptest.NewRequest("POST", "https://harbor.example/security/recovery/contact", nil)
			r.Host = "harbor.example"
			if tc.origin != "" {
				r.Header.Set("Origin", tc.origin)
			}
			if tc.fetchSite != "" {
				r.Header.Set("Sec-Fetch-Site", tc.fetchSite)
			}
			w := httptest.NewRecorder()
			if allowed := s.ownerSettingsMutation(w, r); allowed != tc.wantAllow {
				t.Fatalf("ownerSettingsMutation() = %v, want %v (status %d)", allowed, tc.wantAllow, w.Code)
			}
		})
	}
}
