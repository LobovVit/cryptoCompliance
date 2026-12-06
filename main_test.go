package main

import (
	"net/http"
	"net/http/httptest"
	"testing"
)

func TestHealthzDoesNotRequireDatabase(t *testing.T) {
	app := &App{}
	req := httptest.NewRequest(http.MethodGet, "http://dev.vedcompliance.by/healthz", nil)
	req.Host = "dev.vedcompliance.by"
	res := httptest.NewRecorder()
	app.handler().ServeHTTP(res, req)
	if res.Code != http.StatusOK || res.Body.String() != "{\"ok\":true}\n" {
		t.Fatalf("health response = %d %q", res.Code, res.Body.String())
	}
}
