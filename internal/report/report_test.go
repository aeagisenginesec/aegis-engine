package report

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"aegis/internal/ir"
)

func sampleResult() ir.ScanResult {
	return ir.ScanResult{
		Target:    "/tmp/proj",
		Resources: 3,
		Findings: []ir.Finding{
			{
				RuleID:      "aws-s3-public-acl",
				Title:       "S3 bucket has public ACL",
				Description: "The bucket ACL allows public read access.",
				Severity:    ir.SeverityHigh,
				Resource:    "aws_s3_bucket.data",
				Evidence: ir.Evidence{
					Attribute: "acl",
					Span:      ir.Span{File: "main.tf", StartLine: 12, StartCol: 3, EndLine: 12, EndCol: 20},
					Actual:    "public-read",
					Expected:  "private",
				},
			},
			{
				RuleID:      "aws-db-master-password",
				Title:       "Database master password in plaintext",
				Description: "Master password is hardcoded.",
				Severity:    ir.SeverityCritical,
				Resource:    "aws_db_instance.main",
				Evidence: ir.Evidence{
					Attribute: "master_password",
					Span:      ir.Span{File: "db.tf", StartLine: 7, StartCol: 3},
					Actual:    "Sup3rSecret123!",
					Expected:  "reference a secrets manager",
				},
			},
		},
		Diagnostics: []ir.Diagnostic{
			{Level: "warning", Message: "unparsed block", Span: ir.Span{File: "odd.tf"}},
		},
	}
}

func TestWriteJSONEnvelope(t *testing.T) {
	var buf bytes.Buffer
	if err := WriteJSON(&buf, sampleResult()); err != nil {
		t.Fatal(err)
	}
	var env map[string]any
	if err := json.Unmarshal(buf.Bytes(), &env); err != nil {
		t.Fatalf("JSON output does not parse: %v", err)
	}
	if env["aegis_version"] != Version {
		t.Errorf("missing/wrong aegis_version: %v", env["aegis_version"])
	}
	if env["target"] != "/tmp/proj" {
		t.Errorf("wrong target: %v", env["target"])
	}
	if env["resources_scanned"] != nil {
		t.Errorf("legacy resources_scanned key should be gone: %v", env["resources_scanned"])
	}
	summary, ok := env["summary"].(map[string]any)
	if !ok {
		t.Fatalf("missing summary block: %v", env["summary"])
	}
	if summary["resources"] != float64(3) {
		t.Errorf("wrong summary.resources: %v", summary["resources"])
	}
	if summary["findings"] != float64(2) {
		t.Errorf("wrong summary.findings: %v", summary["findings"])
	}
	if summary["critical"] != float64(1) || summary["high"] != float64(1) {
		t.Errorf("wrong severity rollup: %v", summary)
	}
	findings, ok := env["findings"].([]any)
	if !ok || len(findings) != 2 {
		t.Fatalf("expected 2 findings, got %v", env["findings"])
	}
	// Secret redaction must fire in JSON output (flat evidence string).
	second := findings[1].(map[string]any)
	if ev, _ := second["evidence"].(string); !strings.Contains(ev, "[REDACTED]") {
		t.Errorf("secret not redacted in JSON evidence: %v", ev)
	}
	if second["file"] != "db.tf" || second["line"] != float64(7) {
		t.Errorf("location not flattened: file=%v line=%v", second["file"], second["line"])
	}
	first := findings[0].(map[string]any)
	if ev, _ := first["evidence"].(string); ev != `acl = public-read` {
		t.Errorf("flat evidence wrong: %q", ev)
	}
	if first["expected"] != "private" {
		t.Errorf("expected field wrong: %v", first["expected"])
	}
}

func TestWriteSARIFValid(t *testing.T) {
	var buf bytes.Buffer
	if err := WriteSARIF(&buf, sampleResult()); err != nil {
		t.Fatal(err)
	}
	var log map[string]any
	if err := json.Unmarshal(buf.Bytes(), &log); err != nil {
		t.Fatalf("SARIF output does not parse as JSON: %v", err)
	}
	if log["version"] != "2.1.0" {
		t.Errorf("wrong SARIF version: %v", log["version"])
	}
	runs := log["runs"].([]any)
	if len(runs) != 1 {
		t.Fatalf("expected exactly 1 run, got %d", len(runs))
	}
	run := runs[0].(map[string]any)
	driver := run["tool"].(map[string]any)["driver"].(map[string]any)
	if driver["name"] != "aegis" {
		t.Errorf("wrong tool name: %v", driver["name"])
	}
	rules := driver["rules"].([]any)
	if len(rules) != 2 {
		t.Errorf("expected 2 rules derived from findings, got %d", len(rules))
	}
	results := run["results"].([]any)
	if len(results) != 2 {
		t.Fatalf("expected 2 results, got %d", len(results))
	}
	r0 := results[0].(map[string]any)
	if r0["ruleId"] != "aws-s3-public-acl" {
		t.Errorf("wrong ruleId: %v", r0["ruleId"])
	}
	if r0["level"] != "error" { // high -> error
		t.Errorf("wrong level mapping for high: %v", r0["level"])
	}
	loc := r0["locations"].([]any)[0].(map[string]any)["physicalLocation"].(map[string]any)
	if loc["artifactLocation"].(map[string]any)["uri"] != "main.tf" {
		t.Errorf("wrong artifact uri: %v", loc["artifactLocation"])
	}
	region := loc["region"].(map[string]any)
	if region["startLine"] != float64(12) || region["startColumn"] != float64(3) {
		t.Errorf("wrong region mapping: %v", region)
	}
	// Secret redaction fires in SARIF messages/evidence too (evidence isn't in
	// SARIF results, but the redacted copy must not leak via rules either).
	if strings.Contains(buf.String(), "Sup3rSecret123!") {
		t.Errorf("secret leaked into SARIF output")
	}
}

func TestWriteSARIFLevels(t *testing.T) {
	res := ir.ScanResult{Target: "t", Findings: []ir.Finding{}}
	for sev, want := range map[ir.Severity]string{
		ir.SeverityCritical: "error",
		ir.SeverityHigh:     "error",
		ir.SeverityMedium:   "warning",
		ir.SeverityLow:      "note",
		ir.SeverityInfo:     "note",
	} {
		res.Findings = []ir.Finding{{
			RuleID:   "r-" + string(sev),
			Title:    "t",
			Severity: sev,
			Evidence: ir.Evidence{Span: ir.Span{File: "f.tf", StartLine: 1, StartCol: 1}},
		}}
		var buf bytes.Buffer
		if err := WriteSARIF(&buf, res); err != nil {
			t.Fatal(err)
		}
		var log map[string]any
		_ = json.Unmarshal(buf.Bytes(), &log)
		got := log["runs"].([]any)[0].(map[string]any)["results"].([]any)[0].(map[string]any)["level"]
		if got != want {
			t.Errorf("severity %s: got level %v, want %v", sev, got, want)
		}
	}
}

func TestWriteTextComplianceSummaries(t *testing.T) {
	res := sampleResult()
	res.ComplianceSummaries = []*ir.ComplianceSummary{
		{Framework: "NIST-800-53", ControlsTotal: 10, ControlsPassing: 9, ControlsFailing: 1, FailedControls: []string{"SC-28"}},
		{Framework: "SOC2", ControlsTotal: 5, ControlsPassing: 5},
	}
	var buf bytes.Buffer
	if err := WriteText(&buf, res); err != nil {
		t.Fatal(err)
	}
	out := buf.String()
	for _, want := range []string{
		"compliance NIST-800-53: 9/10 controls passing",
		"SC-28",
		"compliance SOC2: 5/5 controls passing",
	} {
		if !strings.Contains(out, want) {
			t.Errorf("text output should contain %q, got:\n%s", want, out)
		}
	}
}

func TestWriteText(t *testing.T) {
	var buf bytes.Buffer
	if err := WriteText(&buf, sampleResult()); err != nil {
		t.Fatal(err)
	}
	out := buf.String()
	// Severity-grouped sections, most severe first.
	critIdx := strings.Index(out, "CRITICAL (1)")
	highIdx := strings.Index(out, "HIGH (1)")
	if critIdx < 0 || highIdx < 0 {
		t.Fatalf("missing severity group headers:\n%s", out)
	}
	if critIdx > highIdx {
		t.Errorf("critical group should come before high:\n%s", out)
	}
	if !strings.Contains(out, "aws-s3-public-acl  S3 bucket has public ACL") {
		t.Errorf("missing expected finding line:\n%s", out)
	}
	if !strings.Contains(out, "main.tf:12  aws_s3_bucket.data") {
		t.Errorf("missing location line:\n%s", out)
	}
	if !strings.Contains(out, "evidence: acl = public-read") {
		t.Errorf("missing evidence line:\n%s", out)
	}
	if !strings.Contains(out, "findings:  2  (critical 1, high 1, medium 0, low 0)") {
		t.Errorf("missing summary rollup:\n%s", out)
	}
	if strings.Contains(out, "Sup3rSecret123!") {
		t.Errorf("secret leaked into text output")
	}
	if !strings.Contains(out, "[REDACTED]") {
		t.Errorf("expected redacted marker in text output")
	}
}

func TestWriteTextNoColorByDefault(t *testing.T) {
	var buf bytes.Buffer
	if err := WriteText(&buf, sampleResult()); err != nil {
		t.Fatal(err)
	}
	out := buf.String()
	if strings.Contains(out, "\x1b[") {
		t.Errorf("default WriteText must not emit ANSI codes:\n%s", out)
	}
	// Findings are separated by a blank line.
	if !strings.Contains(out, "aws_s3_bucket.data\n\n") && !strings.Contains(out, "\n\n  aws-db-master-password") {
		// Fallback: count blank-line separators between the two finding cards.
		critIdx := strings.Index(out, "CRITICAL (1)")
		highIdx := strings.Index(out, "HIGH (1)")
		segment := out[critIdx:highIdx]
		if !strings.Contains(segment, "\n\n") {
			t.Errorf("expected blank line after finding card:\n%s", out)
		}
	}
}

func TestWriteTextWithColor(t *testing.T) {
	var buf bytes.Buffer
	if err := WriteTextWithOptions(&buf, sampleResult(), TextOptions{Color: true}); err != nil {
		t.Fatal(err)
	}
	out := buf.String()
	if !strings.Contains(out, "\x1b[") {
		t.Fatalf("colored output must contain ANSI codes:\n%s", out)
	}
	// Critical header painted bold bright red.
	if !strings.Contains(out, "\x1b[1;91mCRITICAL (1)\x1b[0m") {
		t.Errorf("critical header not colored:\n%s", out)
	}
	// High header painted orange (256-color).
	if !strings.Contains(out, "\x1b[38;5;208mHIGH (1)\x1b[0m") {
		t.Errorf("high header not colored:\n%s", out)
	}
	// Rule ID bolded.
	if !strings.Contains(out, "\x1b[1maws-s3-public-acl\x1b[0m") {
		t.Errorf("rule ID not bolded:\n%s", out)
	}
	// Rollup severity counts colored.
	if !strings.Contains(out, "\x1b[1;91mcritical\x1b[0m 1") {
		t.Errorf("rollup critical count not colored:\n%s", out)
	}
	// Stripping ANSI codes must yield the plain rendering.
	plain := stripANSI(out)
	var pbuf bytes.Buffer
	if err := WriteText(&pbuf, sampleResult()); err != nil {
		t.Fatal(err)
	}
	if plain != pbuf.String() {
		t.Errorf("colored output differs from plain beyond ANSI codes")
	}
}

func stripANSI(s string) string {
	var b strings.Builder
	inEsc := false
	for i := 0; i < len(s); i++ {
		if !inEsc {
			if s[i] == 0x1b && i+1 < len(s) && s[i+1] == '[' {
				inEsc = true
				i++
				continue
			}
			b.WriteByte(s[i])
			continue
		}
		if (s[i] >= 'a' && s[i] <= 'z') || (s[i] >= 'A' && s[i] <= 'Z') {
			inEsc = false
		}
	}
	return b.String()
}

func TestWriteTextFindingLayout(t *testing.T) {
	var buf bytes.Buffer
	if err := WriteText(&buf, sampleResult()); err != nil {
		t.Fatal(err)
	}
	out := buf.String()
	// Plain-language "why" line from the description.
	if !strings.Contains(out, "why: The bucket ACL allows public read access.") {
		t.Errorf("missing why line:\n%s", out)
	}
	// Evidence and expected on separate scannable lines.
	if !strings.Contains(out, "evidence: acl = public-read") {
		t.Errorf("missing evidence line:\n%s", out)
	}
	if !strings.Contains(out, "expected: private") {
		t.Errorf("missing expected line:\n%s", out)
	}
	if strings.Contains(out, "(expected:") {
		t.Errorf("expected must not be parenthesized into the evidence line:\n%s", out)
	}
}

func TestWrapField(t *testing.T) {
	lines := wrapField("why", "one two three four five six seven", 20)
	if len(lines) < 2 {
		t.Fatalf("expected wrapping, got %v", lines)
	}
	for _, l := range lines {
		if len(l) > 20 {
			t.Errorf("line exceeds width: %q", l)
		}
	}
	if !strings.HasPrefix(lines[0], "    why: one") {
		t.Errorf("bad first line: %q", lines[0])
	}
	if !strings.HasPrefix(lines[1], "         three") {
		t.Errorf("bad hanging indent: %q", lines[1])
	}
}

func TestWriteSARIFComplianceTags(t *testing.T) {
	res := sampleResult()
	res.Findings[0].Compliance = []ir.ComplianceRef{
		{Framework: "NIST-800-53", Control: "AC-4"},
		{Framework: "CIS-AWS-1.5", Control: "2.1.1"},
	}
	var buf bytes.Buffer
	if err := WriteSARIF(&buf, res); err != nil {
		t.Fatal(err)
	}
	var log map[string]any
	if err := json.Unmarshal(buf.Bytes(), &log); err != nil {
		t.Fatalf("SARIF output does not parse as JSON: %v", err)
	}
	run := log["runs"].([]any)[0].(map[string]any)
	results := run["results"].([]any)
	// Result 0 carries its finding's compliance tags, sorted.
	r0 := results[0].(map[string]any)
	props, ok := r0["properties"].(map[string]any)
	if !ok {
		t.Fatalf("result 0 missing properties: %v", r0)
	}
	tags, ok := props["tags"].([]any)
	wantTags := []string{"CIS-AWS-1.5:2.1.1", "NIST-800-53:AC-4", "framework:CIS-AWS-1.5", "framework:NIST-800-53", "security", "severity:high"}
	if !ok || len(tags) != len(wantTags) {
		t.Fatalf("result 0 tags = %v, want %v", props["tags"], wantTags)
	}
	for i, want := range wantTags {
		if tags[i] != want {
			t.Errorf("result 0 tags = %v, want %v", tags, wantTags)
			break
		}
	}
	// Rule metadata carries the union of its findings' tags.
	rules := run["tool"].(map[string]any)["driver"].(map[string]any)["rules"].([]any)
	ruleProps, ok := rules[0].(map[string]any)["properties"].(map[string]any)
	if !ok {
		t.Fatalf("rule 0 missing properties: %v", rules[0])
	}
	ruleTags, ok := ruleProps["tags"].([]any)
	if !ok || len(ruleTags) != 6 {
		t.Fatalf("rule 0 tags = %v, want 6 entries", ruleProps["tags"])
	}
	if ruleProps["severity"] != "high" {
		t.Errorf("rule 0 severity = %v, want high", ruleProps["severity"])
	}
	// Result 1 has no compliance mappings, but still carries a
	// severity tag and severity property.
	r1 := results[1].(map[string]any)
	r1Props, ok := r1["properties"].(map[string]any)
	if !ok {
		t.Fatalf("result 1 missing properties: %v", r1)
	}
	r1Tags, ok := r1Props["tags"].([]any)
	if !ok || len(r1Tags) != 2 {
		t.Fatalf("result 1 tags = %v, want severity tag only", r1Props["tags"])
	}
	if r1Props["severity"] == nil || r1Props["severity"] == "" {
		t.Errorf("result 1 missing severity property: %v", r1Props)
	}
}

func TestWriteSARIFPartialFingerprints(t *testing.T) {
	sarifFingerprints := func(res ir.ScanResult) []string {
		var buf bytes.Buffer
		if err := WriteSARIF(&buf, res); err != nil {
			t.Fatal(err)
		}
		var log map[string]any
		if err := json.Unmarshal(buf.Bytes(), &log); err != nil {
			t.Fatalf("SARIF output does not parse as JSON: %v", err)
		}
		results := log["runs"].([]any)[0].(map[string]any)["results"].([]any)
		var fps []string
		for _, r := range results {
			pf, ok := r.(map[string]any)["partialFingerprints"].(map[string]any)
			if !ok {
				t.Fatalf("result missing partialFingerprints: %v", r)
			}
			fp, ok := pf["aegis/v1"].(string)
			if !ok || fp == "" {
				t.Fatalf("missing aegis/v1 fingerprint: %v", pf)
			}
			if len(fp) != 64 {
				t.Errorf("fingerprint %q is not a SHA-256 hex string", fp)
			}
			fps = append(fps, fp)
		}
		return fps
	}
	// Stable across runs on the same input.
	first := sarifFingerprints(sampleResult())
	second := sarifFingerprints(sampleResult())
	for i := range first {
		if first[i] != second[i] {
			t.Errorf("fingerprint unstable across runs: %q vs %q", first[i], second[i])
		}
	}
	// Distinct findings get distinct fingerprints.
	if first[0] == first[1] {
		t.Errorf("distinct findings share a fingerprint: %q", first[0])
	}
	// Moving a finding to another line changes its fingerprint.
	moved := sampleResult()
	moved.Findings[0].Evidence.Span.StartLine = 99
	third := sarifFingerprints(moved)
	if third[0] == first[0] {
		t.Errorf("fingerprint did not change when the line moved")
	}
}

func TestSarifURI(t *testing.T) {
	cases := map[string]string{
		"":                  "unknown",
		"./main.tf":         "main.tf",
		"dir\\main.tf":      "dir/main.tf",
		"main.tf":           "main.tf",
		"/nonexistent/x.tf": "/nonexistent/x.tf",
	}
	for in, want := range cases {
		if got := sarifURI(in); got != want {
			t.Errorf("sarifURI(%q) = %q, want %q", in, got, want)
		}
	}
}

func TestClampMin1(t *testing.T) {
	for in, want := range map[int]int{-5: 1, 0: 1, 1: 1, 7: 7} {
		if got := clampMin1(in); got != want {
			t.Errorf("clampMin1(%d) = %d, want %d", in, got, want)
		}
	}
}

func TestSecuritySeverity(t *testing.T) {
	cases := map[ir.Severity]string{
		ir.SeverityCritical: "9.5",
		ir.SeverityHigh:     "8.0",
		ir.SeverityMedium:   "5.5",
		ir.SeverityLow:      "2.0",
		ir.SeverityInfo:     "1.0",
	}
	for sev, want := range cases {
		if got := securitySeverity(sev); got != want {
			t.Errorf("securitySeverity(%s) = %s, want %s", sev, got, want)
		}
	}
}

func TestWriteSARIFEmptyAndRuleUnion(t *testing.T) {
	var buf bytes.Buffer
	if err := WriteSARIF(&buf, ir.ScanResult{}); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(buf.String(), `"rules": []`) || !strings.Contains(buf.String(), `"results": []`) {
		t.Errorf("empty SARIF must carry empty arrays, got %s", buf.String())
	}
	// Same rule twice with different controls: rule tags are the union,
	// help carries remediation, helpUri carries the first reference.
	res := sampleResult()
	res.Findings[0].Remediation = "Set the ACL to private."
	res.Findings[0].References = []string{"https://example.com/s3-acl"}
	res.Findings[0].Compliance = []ir.ComplianceRef{{Framework: "CIS-AWS-1.5", Control: "2.1.1"}}
	dup := res.Findings[0]
	dup.Resource = "aws_s3_bucket.other"
	dup.Compliance = []ir.ComplianceRef{{Framework: "NIST-800-53", Control: "AC-4"}}
	res.Findings = append(res.Findings, dup)
	buf.Reset()
	if err := WriteSARIF(&buf, res); err != nil {
		t.Fatal(err)
	}
	var log map[string]any
	if err := json.Unmarshal(buf.Bytes(), &log); err != nil {
		t.Fatal(err)
	}
	rules := log["runs"].([]any)[0].(map[string]any)["tool"].(map[string]any)["driver"].(map[string]any)["rules"].([]any)
	if len(rules) != 2 {
		t.Fatalf("want 2 deduplicated rules, got %d", len(rules))
	}
	rule0 := rules[0].(map[string]any)
	tags := rule0["properties"].(map[string]any)["tags"].([]any)
	joined := ""
	for _, tag := range tags {
		joined += tag.(string) + " "
	}
	for _, want := range []string{"CIS-AWS-1.5:2.1.1", "NIST-800-53:AC-4", "severity:high"} {
		if !strings.Contains(joined, want) {
			t.Errorf("rule union tags %q missing %q", joined, want)
		}
	}
	if rule0["helpUri"] != "https://example.com/s3-acl" {
		t.Errorf("helpUri = %v", rule0["helpUri"])
	}
	help := rule0["help"].(map[string]any)["text"].(string)
	if !strings.Contains(help, "How to fix:") || !strings.Contains(help, "Set the ACL to private.") {
		t.Errorf("help missing remediation: %q", help)
	}
	if rule0["properties"].(map[string]any)["security-severity"] != "8.0" {
		t.Errorf("security-severity = %v", rule0["properties"])
	}
}

func TestWriteSARIFChunks(t *testing.T) {
	var findings []ir.Finding
	for i := 0; i < 7; i++ {
		findings = append(findings, ir.Finding{
			RuleID: "AEGIS-TEST-001", Title: "t", Severity: ir.SeverityHigh,
			Resource: "aws_s3_bucket.b",
			Evidence: ir.Evidence{Attribute: "acl", Span: ir.Span{File: "main.tf", StartLine: i + 1}},
		})
	}
	dir := t.TempDir()
	chunks, err := WriteSARIFChunks(dir, ir.ScanResult{Findings: findings}, 3)
	if err != nil {
		t.Fatal(err)
	}
	if len(chunks) != 3 || chunks[0].Results != 3 || chunks[1].Results != 3 || chunks[2].Results != 1 {
		t.Fatalf("chunks = %+v", chunks)
	}
	total := 0
	for _, c := range chunks {
		data, err := os.ReadFile(filepath.Join(dir, c.File))
		if err != nil {
			t.Fatal(err)
		}
		var doc map[string]any
		if err := json.Unmarshal(data, &doc); err != nil {
			t.Fatalf("chunk %s invalid JSON: %v", c.File, err)
		}
		total += c.Results
	}
	if total != 7 {
		t.Errorf("total = %d, want 7", total)
	}
	if _, err := os.Stat(filepath.Join(dir, "chunks.json")); err != nil {
		t.Errorf("manifest missing: %v", err)
	}
	// Empty scan: one empty chunk, valid manifest.
	chunks, err = WriteSARIFChunks(t.TempDir(), ir.ScanResult{}, 5000)
	if err != nil || len(chunks) != 1 || chunks[0].Results != 0 {
		t.Errorf("empty chunks = %+v err=%v", chunks, err)
	}
	if _, err := WriteSARIFChunks(t.TempDir(), ir.ScanResult{}, 0); err == nil {
		t.Error("size 0 should error")
	}
}
