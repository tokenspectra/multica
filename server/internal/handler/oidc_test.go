package handler

import (
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestOIDCProviderFromEnv(t *testing.T) {
	for _, k := range []string{"OIDC_CLIENT_ID", "OIDC_CLIENT_SECRET", "OIDC_REDIRECT_URI", "OIDC_AUTHORIZE_URL", "OIDC_TOKEN_URL", "OIDC_USERINFO_URL", "OIDC_SCOPES", "OIDC_DISPLAY_NAME"} {
		t.Setenv(k, "")
	}
	t.Setenv("GOOGLE_CLIENT_ID", "google-client")
	t.Setenv("GOOGLE_CLIENT_SECRET", "google-secret")
	if p := oidcProviderFromEnv(); !p.IsGoogle() || p.ClientID != "google-client" || p.AuthorizeURL != googleAuthorizeURL || p.AuthMethod != "google" {
		t.Fatalf("GOOGLE_* only: got %+v, want the built-in provider", p)
	}

	t.Setenv("OIDC_CLIENT_ID", "oidc-client")
	t.Setenv("OIDC_TOKEN_URL", "https://idp.example/token")
	t.Setenv("OIDC_USERINFO_URL", "https://idp.example/userinfo")
	if p := oidcProviderFromEnv(); p.IsGoogle() || p.ClientID != "oidc-client" || p.AuthMethod != "oidc" || p.Scopes != defaultOIDCScopes {
		t.Fatalf("OIDC_* set: got %+v, want them to win over GOOGLE_*", p)
	}
}

// The code and the client secret must only ever reach the configured provider.
func TestGoogleLoginUsesConfiguredOIDCEndpoints(t *testing.T) {
	t.Setenv("OIDC_CLIENT_ID", "test-client")
	t.Setenv("OIDC_CLIENT_SECRET", "test-secret")
	t.Setenv("OIDC_TOKEN_URL", "https://idp.example/token")
	t.Setenv("OIDC_USERINFO_URL", "https://idp.example/userinfo")

	var urls []string
	h := &Handler{}
	h.googleOAuthHTTPClient = &http.Client{Transport: googleRoundTripper(func(req *http.Request) (*http.Response, error) {
		urls = append(urls, req.URL.String())
		body := `{"access_token":"token"}`
		if strings.HasSuffix(req.URL.Path, "/userinfo") {
			body = `{"name":"No Email"}`
		}
		return &http.Response{StatusCode: http.StatusOK, Header: http.Header{}, Body: io.NopCloser(strings.NewReader(body)), Request: req}, nil
	})}

	rec := httptest.NewRecorder()
	h.GoogleLogin(rec, httptest.NewRequest(http.MethodPost, "/auth/google", strings.NewReader(`{"code":"test-code"}`)))

	if got := strings.Join(urls, " "); got != "https://idp.example/token https://idp.example/userinfo" {
		t.Fatalf("requests went to %q", got)
	}
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("status = %d, want %d for a profile without an email", rec.Code, http.StatusBadRequest)
	}
}
