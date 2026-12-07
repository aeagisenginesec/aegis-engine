package fossa

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"
)

const testToken = "fossa-test-token-SECRET-9f3a"

type recorded struct {
	mu     sync.Mutex
	steps  []string
	auth   []string
	query  []string
	putLen int
	build  buildRequest
}

// newFossaServer implements the three-step SBOM import flow. The
// signed URL points back at the same test server under /upload with a
// signature query parameter, like the real pre-signed URL.
func newFossaServer(t *testing.T, rec *recorded, signedStatus, buildStatus int) *httptest.Server {
	t.Helper()
	var srv *httptest.Server
	mux := http.NewServeMux()
	mux.HandleFunc("/api/components/signed_url", func(w http.ResponseWriter, r *http.Request) {
		rec.mu.Lock()
		rec.steps = append(rec.steps, "signed_url")
		rec.auth = append(rec.auth, r.Header.Get("Authorization"))
		rec.query = append(rec.query, r.URL.RawQuery)
		rec.mu.Unlock()
		if signedStatus != http.StatusOK {
			w.WriteHeader(signedStatus)
			fmt.Fprint(w, `{"error":"nope"}`)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		fmt.Fprintf(w, `{"signedUrl":%q}`, srv.URL+"/upload?sig=SECRET-SIGNATURE")
	})
	mux.HandleFunc("/upload", func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		rec.mu.Lock()
		rec.steps = append(rec.steps, "put")
		rec.auth = append(rec.auth, r.Header.Get("Authorization"))
		rec.putLen = len(body)
		rec.mu.Unlock()
		if r.Method != http.MethodPut {
			w.WriteHeader(http.StatusMethodNotAllowed)
			return
		}
		w.WriteHeader(http.StatusOK)
	})
	mux.HandleFunc("/api/components/build", func(w http.ResponseWriter, r *http.Request) {
		var br buildRequest
		_ = json.NewDecoder(r.Body).Decode(&br)
		rec.mu.Lock()
		rec.steps = append(rec.steps, "build")
		rec.auth = append(rec.auth, r.Header.Get("Authorization"))
		rec.query = append(rec.query, r.URL.RawQuery)
		rec.build = br
		rec.mu.Unlock()
		w.WriteHeader(buildStatus)
	})
	srv = httptest.NewServer(mux)
	t.Cleanup(srv.Close)
	return srv
}

func testConfig(endpoint string) Config {
	return Config{
		Endpoint: endpoint,
		Token:    testToken,
		Project:  "my-infra",
		Revision: "rev-1",
		Timeout:  10 * time.Second,
	}
}

func TestUploadSBOMFullFlow(t *testing.T) {
	rec := &recorded{}
	srv := newFossaServer(t, rec, http.StatusOK, http.StatusCreated)
	sbom := []byte(`{"bomFormat":"CycloneDX","specVersion":"1.6"}`)
	if err := UploadSBOM(context.Background(), testConfig(srv.URL), sbom); err != nil {
		t.Fatalf("UploadSBOM: %v", err)
	}
	if got := strings.Join(rec.steps, ","); got != "signed_url,put,build" {
		t.Errorf("step order = %s, want signed_url,put,build", got)
	}
	// Auth on steps 1 and 3, never on the signed PUT.
	if rec.auth[0] != "Bearer "+testToken {
		t.Errorf("signed_url auth header missing or wrong")
	}
	if rec.auth[1] != "" {
		t.Errorf("PUT must not carry Authorization, got a header")
	}
	if rec.auth[2] != "Bearer "+testToken {
		t.Errorf("build auth header missing or wrong")
	}
	if !strings.Contains(rec.query[0], "packageSpec=my-infra") ||
		!strings.Contains(rec.query[0], "revision=rev-1") ||
		!strings.Contains(rec.query[0], "fileType=sbom") {
		t.Errorf("signed_url query = %q", rec.query[0])
	}
	if rec.putLen != len(sbom) {
		t.Errorf("PUT body = %d bytes, want %d", rec.putLen, len(sbom))
	}
	if len(rec.build.Archives) != 1 || rec.build.Archives[0].PackageSpec != "my-infra" ||
		rec.build.Archives[0].Revision != "rev-1" || rec.build.Archives[0].FileType != "sbom" {
		t.Errorf("build body = %+v", rec.build)
	}
	if rec.build.SelectedTeams == nil {
		t.Errorf("selectedTeams must be an empty array, not null")
	}
}

func TestUploadSBOMDryRunNoNetwork(t *testing.T) {
	cfg := testConfig("https://app.fossa.com")
	cfg.Token = ""
	cfg.DryRun = true
	// An unroutable endpoint proves no network I/O happens.
	cfg.Endpoint = "https://127.0.0.1:1"
	if err := UploadSBOM(context.Background(), cfg, []byte("{}")); err != nil {
		t.Fatalf("dry-run UploadSBOM: %v", err)
	}
}

func TestUploadSBOMAuthErrorNoTokenLeak(t *testing.T) {
	rec := &recorded{}
	srv := newFossaServer(t, rec, http.StatusUnauthorized, http.StatusCreated)
	err := UploadSBOM(context.Background(), testConfig(srv.URL), []byte("{}"))
	if err == nil {
		t.Fatal("expected error on HTTP 401")
	}
	if strings.Contains(err.Error(), testToken) {
		t.Errorf("error leaks token: %v", err)
	}
	if !strings.Contains(err.Error(), "401") {
		t.Errorf("error should name the status: %v", err)
	}
}

func TestUploadSBOMBuildErrorNoLeak(t *testing.T) {
	rec := &recorded{}
	srv := newFossaServer(t, rec, http.StatusOK, http.StatusInternalServerError)
	err := UploadSBOM(context.Background(), testConfig(srv.URL), []byte("{}"))
	if err == nil {
		t.Fatal("expected error on build HTTP 500")
	}
	if strings.Contains(err.Error(), testToken) || strings.Contains(err.Error(), "SECRET-SIGNATURE") {
		t.Errorf("error leaks a credential: %v", err)
	}
}

func TestValidate(t *testing.T) {
	base := testConfig("https://app.fossa.com")
	if err := base.Validate(); err != nil {
		t.Fatalf("valid config rejected: %v", err)
	}
	cases := []struct {
		name   string
		mutate func(*Config)
	}{
		{"no project", func(c *Config) { c.Project = "" }},
		{"no revision", func(c *Config) { c.Revision = "" }},
		{"no token", func(c *Config) { c.Token = "" }},
		{"plain http remote", func(c *Config) { c.Endpoint = "http://app.fossa.com" }},
		{"userinfo", func(c *Config) { c.Endpoint = "https://user:pass@app.fossa.com" }},
		{"bad scheme", func(c *Config) { c.Endpoint = "ftp://app.fossa.com" }},
	}
	for _, tc := range cases {
		cfg := base
		tc.mutate(&cfg)
		if err := cfg.Validate(); err == nil {
			t.Errorf("%s: expected validation error", tc.name)
		} else if strings.Contains(err.Error(), testToken) {
			t.Errorf("%s: error leaks token: %v", tc.name, err)
		}
	}
	// Loopback HTTP is allowed for tests; dry-run needs no token.
	loop := base
	loop.Endpoint = "http://127.0.0.1:8080"
	if err := loop.Validate(); err != nil {
		t.Errorf("loopback http rejected: %v", err)
	}
	dry := base
	dry.Token = ""
	dry.DryRun = true
	if err := dry.Validate(); err != nil {
		t.Errorf("dry-run without token rejected: %v", err)
	}
	// Empty endpoint defaults to the FOSSA SaaS host.
	def := base
	def.Endpoint = ""
	if def.endpoint() != DefaultEndpoint {
		t.Errorf("default endpoint = %q", def.endpoint())
	}
}
