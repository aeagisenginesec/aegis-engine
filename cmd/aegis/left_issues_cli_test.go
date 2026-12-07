package main

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

const leftIssuesTF = `resource "aws_s3_bucket" "data" {
  bucket = "left-issues-test"
  acl    = "public-read"
}

resource "aws_kms_key" "main" {
  customer_master_key_spec = "RSA_4096"
}

resource "aws_lb_listener" "https" {
  protocol   = "HTTPS"
  ssl_policy = "ELBSecurityPolicy-TLS13-1-2-2021-06"
}
`

func writeLeftIssuesFixture(t *testing.T) string {
	t.Helper()
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "main.tf"), []byte(leftIssuesTF), 0o644); err != nil {
		t.Fatal(err)
	}
	return dir
}

func TestScanCBOM(t *testing.T) {
	dir := writeLeftIssuesFixture(t)
	out := filepath.Join(dir, "cbom.json")
	var stdout, stderr bytes.Buffer
	code := run([]string{"scan", dir, "--format=json", "--cbom", "--cbom-out", out}, &stdout, &stderr)
	if code != 0 && code != 1 {
		t.Fatalf("code = %d stderr=%s", code, stderr.String())
	}
	if !strings.Contains(stderr.String(), "CBOM") {
		t.Errorf("stderr missing CBOM note: %s", stderr.String())
	}
	data, err := os.ReadFile(out)
	if err != nil {
		t.Fatal(err)
	}
	var doc struct {
		Schema  string         `json:"schema"`
		Summary map[string]int `json:"summary"`
		Assets  []struct {
			Attribute string `json:"attribute"`
			Quantum   string `json:"quantum_risk"`
		} `json:"assets"`
	}
	if err := json.Unmarshal(data, &doc); err != nil {
		t.Fatal(err)
	}
	if doc.Schema != "aegis-cbom/1" || doc.Summary["classical-asymmetric"] < 1 {
		t.Errorf("cbom doc = %+v", doc)
	}
	// --cbom-out without --cbom is a usage error.
	var so, se bytes.Buffer
	if code := run([]string{"scan", dir, "--cbom-out", out}, &so, &se); code != 2 {
		t.Errorf("cbom-out alone code = %d, want 2", code)
	}
}

func TestScanSARIFChunks(t *testing.T) {
	dir := writeLeftIssuesFixture(t)
	outDir := filepath.Join(dir, "chunks")
	var stdout, stderr bytes.Buffer
	code := run([]string{"scan", dir, "--format=sarif", "--sarif-chunk-size=1", "--sarif-out-dir", outDir}, &stdout, &stderr)
	if code != 0 && code != 1 {
		t.Fatalf("code = %d stderr=%s", code, stderr.String())
	}
	manifest, err := os.ReadFile(filepath.Join(outDir, "chunks.json"))
	if err != nil {
		t.Fatal(err)
	}
	var m struct {
		TotalResults int `json:"total_results"`
		Chunks       []struct {
			File    string `json:"file"`
			Results int    `json:"results"`
		} `json:"chunks"`
	}
	if err := json.Unmarshal(manifest, &m); err != nil {
		t.Fatal(err)
	}
	if m.TotalResults == 0 || len(m.Chunks) != m.TotalResults {
		t.Errorf("manifest = %+v, want one chunk per result at size 1", m)
	}
	// Chunking without sarif format is a usage error.
	var so, se bytes.Buffer
	if code := run([]string{"scan", dir, "--format=json", "--sarif-chunk-size=5"}, &so, &se); code != 2 {
		t.Errorf("chunk without sarif code = %d, want 2", code)
	}
}

// Compliance summary must be recomputed after baseline suppression:
// suppressing every finding must flip failing controls to passing.
func TestComplianceSummaryRecomputedAfterBaseline(t *testing.T) {
	dir := writeLeftIssuesFixture(t)
	baseline := filepath.Join(dir, "baseline.json")
	var stdout, stderr bytes.Buffer
	run([]string{"scan", dir, "--format=json", "--baseline-out", baseline}, &stdout, &stderr)

	stdout.Reset()
	stderr.Reset()
	code := run([]string{"scan", dir, "--format=json", "--compliance=all", "--baseline", baseline}, &stdout, &stderr)
	if code != 0 {
		t.Fatalf("suppressed scan code = %d, want 0, stderr=%s", code, stderr.String())
	}
	var env struct {
		Findings            []any `json:"findings"`
		ComplianceSummaries []struct {
			Framework       string `json:"framework"`
			ControlsFailing int    `json:"controls_failing"`
		} `json:"compliance_summaries"`
	}
	if err := json.Unmarshal(stdout.Bytes(), &env); err != nil {
		t.Fatal(err)
	}
	if len(env.Findings) != 0 {
		t.Errorf("findings = %d, want 0 after baseline", len(env.Findings))
	}
	if len(env.ComplianceSummaries) == 0 {
		t.Fatal("no compliance summaries")
	}
	for _, s := range env.ComplianceSummaries {
		if s.ControlsFailing != 0 {
			t.Errorf("%s controls_failing = %d after full baseline suppression, want 0", s.Framework, s.ControlsFailing)
		}
	}
}
