// Package fossa uploads an Aegis CycloneDX SBOM to FOSSA using the
// FOSSA SBOM import API (docs.fossa.com/docs/sbom/importing-sboms).
//
// Flow, per the FOSSA docs:
//  1. GET {endpoint}/api/components/signed_url with query parameters
//     packageSpec, revision and fileType=sbom, authenticated with
//     "Authorization: Bearer <token>". Returns {"signedUrl": "..."},
//     valid for 5 minutes.
//  2. PUT the SBOM bytes to the signed URL. No Authorization header:
//     the signature in the URL is the credential for this step.
//  3. POST {endpoint}/api/components/build?fileType=sbom with a JSON
//     body naming the uploaded archive. 201 Created means the import
//     is queued for analysis.
//
// Security properties, by design:
//   - The token comes from the FOSSA_API_KEY environment variable in
//     the CLI, never from a flag value, and is never logged, never
//     placed in a URL, and never included in an error message.
//   - The signed URL is a short-lived credential too: it is never
//     logged and never included in an error message.
//   - The endpoint must be HTTPS. Plain HTTP is accepted only for
//     loopback hosts (localhost, 127.0.0.1, ::1), which exists for
//     tests and local FOSSA-compatible receivers.
//   - Authenticated calls never follow a redirect to a different
//     host, so the Bearer token cannot be forwarded off-endpoint.
//   - Response bodies are read with a hard cap and never echoed into
//     errors, so a hostile or broken endpoint cannot make the client
//     buffer unbounded data or leak content into logs.
//   - Upload failure never loses the local scan result: the CLI
//     writes the local report first and treats a failed upload as a
//     warning (or, with FailOnError, as exit 2).
package fossa

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"strings"
	"time"

	"aegis/internal/version"
)

// Defaults.
const (
	// DefaultEndpoint is the FOSSA SaaS API base URL.
	DefaultEndpoint = "https://app.fossa.com"
	// DefaultTimeout bounds the whole upload flow (all three calls).
	DefaultTimeout = 60 * time.Second
	// maxResponseBody caps how much of a response body is read.
	maxResponseBody = 1 << 20 // 1 MiB
	// fileType is the FOSSA import file type for SBOM uploads.
	fileType = "sbom"
)

// Config carries everything UploadSBOM needs. Validate must pass
// before any upload.
type Config struct {
	// Endpoint is the FOSSA API base URL. Empty means DefaultEndpoint.
	// HTTPS is required, except loopback hosts for tests.
	Endpoint string
	// Token is the FOSSA API key, sent as "Authorization: Bearer".
	// The CLI reads it from FOSSA_API_KEY only. Never logged.
	Token string
	// Project is the FOSSA packageSpec (project locator) the SBOM
	// import is filed under.
	Project string
	// Revision identifies this upload within the project, for
	// example a git SHA, a release tag, or a timestamped scan ID.
	Revision string
	// Timeout bounds the whole flow. Zero means DefaultTimeout.
	Timeout time.Duration
	// DryRun makes UploadSBOM a no-op that performs no network I/O.
	// The CLI prints what would be sent. No token is required.
	DryRun bool
	// FailOnError makes the CLI exit 2 when the upload fails. The
	// default (false) only warns, so a FOSSA outage cannot turn a
	// clean scan into a failed one.
	FailOnError bool
}

// endpoint returns the effective base URL with no trailing slash.
func (c Config) endpoint() string {
	ep := strings.TrimSpace(c.Endpoint)
	if ep == "" {
		ep = DefaultEndpoint
	}
	return strings.TrimRight(ep, "/")
}

func (c Config) timeout() time.Duration {
	if c.Timeout <= 0 {
		return DefaultTimeout
	}
	return c.Timeout
}

// Validate checks cfg before any scan work starts, so a bad config
// fails fast (exit 2) instead of after a full scan. It never includes
// the token in an error.
func (c Config) Validate() error {
	if strings.TrimSpace(c.Project) == "" {
		return fmt.Errorf("fossa: project is required (pass --fossa-project)")
	}
	if strings.TrimSpace(c.Revision) == "" {
		return fmt.Errorf("fossa: revision is required (pass --fossa-revision)")
	}
	if !c.DryRun && strings.TrimSpace(c.Token) == "" {
		return fmt.Errorf("fossa: FOSSA_API_KEY is not set (create a push-only token in FOSSA account settings, then export FOSSA_API_KEY)")
	}
	u, err := url.Parse(c.endpoint())
	if err != nil {
		return fmt.Errorf("fossa: invalid endpoint: %v", err)
	}
	if u.Host == "" {
		return fmt.Errorf("fossa: invalid endpoint %q: missing host", c.endpoint())
	}
	if u.User != nil {
		return fmt.Errorf("fossa: endpoint must not embed credentials (userinfo); pass the token via FOSSA_API_KEY")
	}
	switch strings.ToLower(u.Scheme) {
	case "https":
	case "http":
		if !isLoopbackHost(u.Hostname()) {
			return fmt.Errorf("fossa: refusing plain-http endpoint %s (the API token would cross the wire in cleartext); use https://", safeURL(u))
		}
	default:
		return fmt.Errorf("fossa: unsupported endpoint scheme %q (want https://)", u.Scheme)
	}
	return nil
}

// isLoopbackHost reports whether host is a loopback name or address.
func isLoopbackHost(host string) bool {
	if strings.EqualFold(host, "localhost") {
		return true
	}
	ip := net.ParseIP(host)
	return ip != nil && ip.IsLoopback()
}

// safeURL renders u without userinfo and without the query string, so
// a token pasted into either can never reach a log line or an error.
func safeURL(u *url.URL) string {
	c := *u
	c.User = nil
	c.RawQuery = ""
	c.ForceQuery = false
	return c.String()
}

// signedURLResponse is the step 1 response shape.
type signedURLResponse struct {
	SignedURL string `json:"signedUrl"`
}

// buildRequest is the step 3 request body shape.
type buildRequest struct {
	SelectedTeams []string       `json:"selectedTeams"`
	Archives      []buildArchive `json:"archives"`
}

type buildArchive struct {
	PackageSpec string `json:"packageSpec"`
	Revision    string `json:"revision"`
	FileType    string `json:"fileType"`
}

// UploadSBOM uploads sbom (CycloneDX JSON bytes) to FOSSA for
// cfg.Project at cfg.Revision. In DryRun mode it validates and
// returns nil without any network I/O. Errors name the step and the
// HTTP status; they never contain the token or the signed URL.
func UploadSBOM(ctx context.Context, cfg Config, sbom []byte) error {
	if err := cfg.Validate(); err != nil {
		return err
	}
	if cfg.DryRun {
		return nil
	}
	if len(sbom) == 0 {
		return fmt.Errorf("fossa: refusing to upload an empty SBOM")
	}
	ctx, cancel := context.WithTimeout(ctx, cfg.timeout())
	defer cancel()

	client := &http.Client{
		// Authenticated calls must never forward the Bearer token to
		// a different host via redirect. Same-host redirects are
		// followed (bounded by the standard 10-hop limit).
		CheckRedirect: func(req *http.Request, via []*http.Request) error {
			if len(via) > 0 && !strings.EqualFold(req.URL.Host, via[0].URL.Host) {
				return fmt.Errorf("fossa: refusing redirect to a different host")
			}
			if len(via) >= 10 {
				return fmt.Errorf("fossa: too many redirects")
			}
			return nil
		},
	}

	signedURL, err := fetchSignedURL(ctx, client, cfg)
	if err != nil {
		return err
	}
	if err := putSBOM(ctx, client, signedURL, sbom); err != nil {
		return err
	}
	return triggerBuild(ctx, client, cfg)
}

// fetchSignedURL performs step 1: GET the signed upload URL.
func fetchSignedURL(ctx context.Context, client *http.Client, cfg Config) (string, error) {
	q := url.Values{}
	q.Set("packageSpec", cfg.Project)
	q.Set("revision", cfg.Revision)
	q.Set("fileType", fileType)
	reqURL := cfg.endpoint() + "/api/components/signed_url?" + q.Encode()
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, reqURL, nil)
	if err != nil {
		return "", fmt.Errorf("fossa: building signed_url request: %v", err)
	}
	req.Header.Set("Authorization", "Bearer "+cfg.Token)
	req.Header.Set("Accept", "application/json")
	req.Header.Set("User-Agent", "aegis/"+version.Version)

	resp, err := client.Do(req)
	if err != nil {
		return "", fmt.Errorf("fossa: signed_url request failed: %v", scrubErr(err, cfg.Token))
	}
	defer resp.Body.Close()
	body, _ := io.ReadAll(io.LimitReader(resp.Body, maxResponseBody))
	if resp.StatusCode != http.StatusOK {
		return "", statusError("signed_url", resp.StatusCode)
	}
	var out signedURLResponse
	if err := json.Unmarshal(body, &out); err != nil || strings.TrimSpace(out.SignedURL) == "" {
		return "", fmt.Errorf("fossa: signed_url response did not contain a signedUrl")
	}
	u, err := url.Parse(out.SignedURL)
	if err != nil || u.Host == "" || (u.Scheme != "https" && !(u.Scheme == "http" && isLoopbackHost(u.Hostname()))) {
		return "", fmt.Errorf("fossa: signed_url response contained an invalid upload URL")
	}
	return out.SignedURL, nil
}

// putSBOM performs step 2: PUT the SBOM bytes to the signed URL with
// no Authorization header. The signed URL never appears in errors.
func putSBOM(ctx context.Context, client *http.Client, signedURL string, sbom []byte) error {
	req, err := http.NewRequestWithContext(ctx, http.MethodPut, signedURL, bytes.NewReader(sbom))
	if err != nil {
		return fmt.Errorf("fossa: building SBOM upload request")
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("User-Agent", "aegis/"+version.Version)
	req.ContentLength = int64(len(sbom))

	// A dedicated client for the PUT: redirects are refused outright,
	// because following one could re-send the SBOM body elsewhere.
	putClient := &http.Client{
		Transport: client.Transport,
		CheckRedirect: func(req *http.Request, via []*http.Request) error {
			return http.ErrUseLastResponse
		},
	}
	resp, err := putClient.Do(req)
	if err != nil {
		return fmt.Errorf("fossa: SBOM upload failed: %v", scrubErr(err, signedURL))
	}
	defer resp.Body.Close()
	_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, maxResponseBody))
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return statusError("SBOM upload", resp.StatusCode)
	}
	return nil
}

// triggerBuild performs step 3: POST the build request that queues
// the import for analysis. 201 Created is the documented success.
func triggerBuild(ctx context.Context, client *http.Client, cfg Config) error {
	payload, err := json.Marshal(buildRequest{
		SelectedTeams: []string{},
		Archives: []buildArchive{{
			PackageSpec: cfg.Project,
			Revision:    cfg.Revision,
			FileType:    fileType,
		}},
	})
	if err != nil {
		return fmt.Errorf("fossa: encoding build request: %v", err)
	}
	reqURL := cfg.endpoint() + "/api/components/build?fileType=" + fileType
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, reqURL, bytes.NewReader(payload))
	if err != nil {
		return fmt.Errorf("fossa: building build request: %v", err)
	}
	req.Header.Set("Authorization", "Bearer "+cfg.Token)
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Accept", "application/json")
	req.Header.Set("User-Agent", "aegis/"+version.Version)

	resp, err := client.Do(req)
	if err != nil {
		return fmt.Errorf("fossa: build request failed: %v", scrubErr(err, cfg.Token))
	}
	defer resp.Body.Close()
	_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, maxResponseBody))
	if resp.StatusCode != http.StatusCreated && (resp.StatusCode < 200 || resp.StatusCode >= 300) {
		return statusError("build", resp.StatusCode)
	}
	return nil
}

// statusError renders an HTTP failure with a hint for the common
// auth cases. The response body is never included.
func statusError(step string, status int) error {
	switch status {
	case http.StatusUnauthorized, http.StatusForbidden:
		return fmt.Errorf("fossa: %s rejected with HTTP %d (check FOSSA_API_KEY is a valid token with upload permission)", step, status)
	case http.StatusNotFound:
		return fmt.Errorf("fossa: %s failed with HTTP %d (check the endpoint and that SBOM import is enabled for your FOSSA plan)", step, status)
	default:
		return fmt.Errorf("fossa: %s failed with HTTP %d", step, status)
	}
}

// scrubErr removes a secret value from an error string. Transport
// errors from net/http embed the request URL, which for the PUT step
// is the signed URL (a credential), so it must never reach a log.
func scrubErr(err error, secret string) error {
	if err == nil || secret == "" {
		return err
	}
	msg := err.Error()
	if strings.Contains(msg, secret) {
		msg = strings.ReplaceAll(msg, secret, "***")
		// Also scrub any URL-escaped form of the secret.
		if esc := url.QueryEscape(secret); esc != secret {
			msg = strings.ReplaceAll(msg, esc, "***")
		}
		return fmt.Errorf("%s", msg)
	}
	return err
}
