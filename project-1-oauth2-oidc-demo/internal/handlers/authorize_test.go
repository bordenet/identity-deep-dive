package handlers

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/url"
	"testing"

	"github.com/bordenet/identity-deep-dive/project-1-oauth2-oidc-demo/pkg/models"
)

type authorizeTestStore struct {
	client *models.Client
}

func (s authorizeTestStore) GetClient(_ context.Context, _ string) (*models.Client, error) {
	return s.client, nil
}

func (authorizeTestStore) StoreAuthorizationCode(_ context.Context, _ *models.AuthorizationCode) error {
	return nil
}

func TestAuthorizeRegisteredRedirect(t *testing.T) {
	const registeredURI = "https://client.example/callback?from=demo"
	const state = "one & two + three"
	handler := NewAuthorizeHandler(authorizeTestStore{&models.Client{RedirectURIs: []string{registeredURI}}})

	for _, tt := range []struct {
		name         string
		redirectURI  string
		responseType string
		wantStatus   int
		wantError    string
	}{
		{"success", registeredURI, "code", http.StatusFound, ""},
		{"unsupported response type", registeredURI, "token", http.StatusFound, models.ErrorUnsupportedResponseType},
		{"unregistered URI", "https://other.example/callback", "code", http.StatusBadRequest, ""},
	} {
		t.Run(tt.name, func(t *testing.T) {
			query := url.Values{
				"client_id":     {"demo"},
				"redirect_uri":  {tt.redirectURI},
				"response_type": {tt.responseType},
				"state":         {state},
			}
			w := httptest.NewRecorder()
			handler.ServeHTTP(w, httptest.NewRequest(http.MethodGet, "/authorize?"+query.Encode(), http.NoBody))
			if w.Code != tt.wantStatus {
				t.Fatalf("status = %d, want %d", w.Code, tt.wantStatus)
			}
			location := w.Header().Get("Location")
			if tt.wantStatus == http.StatusBadRequest {
				if location != "" {
					t.Fatalf("unregistered URI received a redirect to %q", location)
				}
				return
			}

			redirect, err := url.Parse(location)
			if err != nil {
				t.Fatal(err)
			}
			result := redirect.Query()
			if redirect.Host != "client.example" || redirect.Path != "/callback" ||
				result.Get("from") != "demo" || result.Get("state") != state {
				t.Fatalf("unexpected callback %q", location)
			}
			if result.Get("error") != tt.wantError || (result.Get("code") == "") != (tt.wantError != "") {
				t.Fatalf("unexpected callback parameters %v", result)
			}
		})
	}
}

func TestAuthorizeErrorEncodesDescription(t *testing.T) {
	handler := NewAuthorizeHandler(nil)
	w := httptest.NewRecorder()
	const description = "Select \"code\""
	handler.writeError(w, models.ErrorInvalidRequest, description, http.StatusBadRequest)

	var response models.ErrorResponse
	if err := json.Unmarshal(w.Body.Bytes(), &response); err != nil {
		t.Fatal(err)
	}
	if w.Code != http.StatusBadRequest || response.Error != models.ErrorInvalidRequest || response.ErrorDescription != description {
		t.Fatalf("unexpected authorization error: status %d, response %+v", w.Code, response)
	}
}
