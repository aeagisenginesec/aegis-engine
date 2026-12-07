// Package report renders ir.ScanResult in the formats Aegis supports.
//
// All writers redact secret-looking evidence values before emitting them:
// any evidence attribute whose key contains password, secret, token or key
// (case-insensitive) has its Actual value replaced with [REDACTED].
// Reports must never leak credentials, even when a rule legitimately
// inspects a sensitive attribute.
package report

import (
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"sort"
	"strings"

	"aegis/internal/ir"
	"aegis/internal/version"
)

// Version is stamped into every report envelope.
const Version = version.Version

// redactedValue is the placeholder written for secret-looking values.
const redactedValue = "[REDACTED]"

// secretKey reports whether an attribute key looks secret-bearing.
func secretKey(key string) bool {
	k := strings.ToLower(key)
	for _, sub := range []string{"password", "passwd", "secret", "token", "apikey", "api_key", "key"} {
		if strings.Contains(k, sub) {
			return true
		}
	}
	return false
}

// redactFindings returns a copy of fs with secret-looking evidence redacted.
func redactFindings(fs []ir.Finding) []ir.Finding {
	out := make([]ir.Finding, 0, len(fs))
	for _, f := range fs {
		if secretKey(f.Evidence.Attribute) {
			f.Evidence.Actual = redactedValue
		}
		out = append(out, f)
	}
	return out
}

// jsonSummary is the at-a-glance rollup every JSON report carries.
type jsonSummary struct {
	Resources       int `json:"resources"`
	FilesDiscovered int `json:"files_discovered"`
	FilesParsed     int `json:"files_parsed"`
	FilesSkipped    int `json:"files_skipped"`
	Findings        int `json:"findings"`
	Critical        int `json:"critical"`
	High            int `json:"high"`
	Medium          int `json:"medium"`
	Low             int `json:"low"`
}

// summarize rolls findings and completeness into a jsonSummary.
func summarize(res ir.ScanResult) jsonSummary {
	s := jsonSummary{
		Resources:       res.Resources,
		FilesDiscovered: res.Completeness.FilesDiscovered,
		FilesParsed:     res.Completeness.FilesParsed,
		FilesSkipped:    res.Completeness.FilesSkipped,
		Findings:        len(res.Findings),
	}
	for _, f := range res.Findings {
		switch f.Severity {
		case ir.SeverityCritical:
			s.Critical++
		case ir.SeverityHigh:
			s.High++
		case ir.SeverityMedium:
			s.Medium++
		case ir.SeverityLow:
			s.Low++
		}
	}
	return s
}

// jsonFinding is the flattened, human-scannable JSON finding shape.
// Location is hoisted to top-level file/line instead of a nested span,
// and evidence is a single readable string.
type jsonFinding struct {
	RuleID      string             `json:"rule_id"`
	Severity    string             `json:"severity"`
	Title       string             `json:"title"`
	Description string             `json:"description"`
	Resource    string             `json:"resource"`
	File        string             `json:"file"`
	Line        int                `json:"line"`
	Evidence    string             `json:"evidence"`
	Expected    string             `json:"expected,omitempty"`
	Remediation string             `json:"remediation,omitempty"`
	References  []string           `json:"references,omitempty"`
	Compliance  []ir.ComplianceRef `json:"compliance,omitempty"`
	Path        []ir.PathStep      `json:"path,omitempty"`
}

// flattenFinding converts an ir.Finding to the flat JSON shape.
// Callers must pass findings through redactFindings first.
func flattenFinding(f ir.Finding) jsonFinding {
	ev := f.Evidence.Actual
	if f.Evidence.Attribute != "" {
		ev = f.Evidence.Attribute + " = " + ev
	}
	return jsonFinding{
		RuleID:      f.RuleID,
		Severity:    string(f.Severity),
		Title:       f.Title,
		Description: f.Description,
		Resource:    f.Resource,
		File:        f.Evidence.Span.File,
		Line:        f.Evidence.Span.StartLine,
		Evidence:    ev,
		Expected:    f.Evidence.Expected,
		Remediation: f.Remediation,
		References:  f.References,
		Compliance:  f.Compliance,
		Path:        f.Path,
	}
}

// flattenFindings converts a redacted finding list to the flat JSON shape.
func flattenFindings(fs []ir.Finding) []jsonFinding {
	out := make([]jsonFinding, 0, len(fs))
	for _, f := range fs {
		out = append(out, flattenFinding(f))
	}
	return out
}

// jsonEnvelope is the versioned JSON report format.
type jsonEnvelope struct {
	Version             string                  `json:"aegis_version"`
	Target              string                  `json:"target"`
	Summary             jsonSummary             `json:"summary"`
	Findings            []jsonFinding           `json:"findings"`
	Diagnostics         []ir.Diagnostic         `json:"diagnostics"`
	Completeness        ir.ScanCompleteness     `json:"scan_completeness"`
	ComplianceSummary   *ir.ComplianceSummary   `json:"compliance_summary,omitempty"`
	ComplianceSummaries []*ir.ComplianceSummary `json:"compliance_summaries,omitempty"`
}

// WriteJSON writes the versioned JSON envelope.
func WriteJSON(w io.Writer, res ir.ScanResult) error {
	diags := res.Diagnostics
	if diags == nil {
		diags = []ir.Diagnostic{}
	}
	redacted := redactFindings(res.Findings)
	env := jsonEnvelope{
		Version:             Version,
		Target:              res.Target,
		Summary:             summarize(res),
		Findings:            flattenFindings(redacted),
		Diagnostics:         diags,
		Completeness:        res.Completeness,
		ComplianceSummary:   res.ComplianceSummary,
		ComplianceSummaries: res.ComplianceSummaries,
	}
	enc := json.NewEncoder(w)
	enc.SetIndent("", "  ")
	return enc.Encode(env)
}

// sarif types — minimal valid SARIF 2.1.0 shape.

type sarifLog struct {
	Schema  string     `json:"$schema"`
	Version string     `json:"version"`
	Runs    []sarifRun `json:"runs"`
}

type sarifRun struct {
	Tool    sarifTool     `json:"tool"`
	Results []sarifResult `json:"results"`
}

type sarifTool struct {
	Driver sarifDriver `json:"driver"`
}

type sarifDriver struct {
	Name           string      `json:"name"`
	Version        string      `json:"version"`
	InformationURI string      `json:"informationUri"`
	Rules          []sarifRule `json:"rules"`
}

type sarifRule struct {
	ID                   string             `json:"id"`
	Name                 string             `json:"name"`
	ShortDescription     sarifMessage       `json:"shortDescription"`
	FullDescription      sarifMessage       `json:"fullDescription,omitempty"`
	Help                 sarifMessage       `json:"help,omitempty"`
	HelpURI              string             `json:"helpUri,omitempty"`
	DefaultConfiguration sarifDefaultConfig `json:"defaultConfiguration,omitempty"`
	Properties           map[string]any     `json:"properties,omitempty"`
}

type sarifDefaultConfig struct {
	Level string `json:"level"`
}

type sarifResult struct {
	RuleID              string            `json:"ruleId"`
	Level               string            `json:"level"`
	Message             sarifMessage      `json:"message"`
	Locations           []sarifLocation   `json:"locations"`
	PartialFingerprints map[string]string `json:"partialFingerprints,omitempty"`
	Properties          map[string]any    `json:"properties,omitempty"`
}

type sarifMessage struct {
	Text string `json:"text"`
}

type sarifLocation struct {
	PhysicalLocation sarifPhysical `json:"physicalLocation"`
}

type sarifPhysical struct {
	ArtifactLocation sarifArtifact `json:"artifactLocation"`
	Region           sarifRegion   `json:"region"`
}

type sarifArtifact struct {
	URI string `json:"uri"`
}

type sarifRegion struct {
	StartLine   int `json:"startLine"`
	StartColumn int `json:"startColumn"`
	EndLine     int `json:"endLine,omitempty"`
	EndColumn   int `json:"endColumn,omitempty"`
}

// sarifLevel maps Aegis severity to SARIF level.
func sarifLevel(s ir.Severity) string {
	switch s {
	case ir.SeverityCritical, ir.SeverityHigh:
		return "error"
	case ir.SeverityMedium:
		return "warning"
	default: // low, info, and anything unknown
		return "note"
	}
}

// WriteAttackPathsJSON writes only findings that carry attack paths,
// as a focused JSON document for kill-chain consumers.
func WriteAttackPathsJSON(w io.Writer, res ir.ScanResult) error {
	findings := filterPathFindings(res.Findings)
	redacted := redactFindings(findings)
	filtered := res
	filtered.Findings = redacted
	env := jsonEnvelope{
		Version:     Version,
		Target:      res.Target,
		Summary:     summarize(filtered),
		Findings:    flattenFindings(redacted),
		Diagnostics: res.Diagnostics,
	}
	enc := json.NewEncoder(w)
	enc.SetIndent("", "  ")
	return enc.Encode(env)
}

// WriteAttackPathsText renders only findings with attack paths as ASCII
// kill-chain diagrams.
func WriteAttackPathsText(w io.Writer, res ir.ScanResult) error {
	findings := filterPathFindings(res.Findings)
	fmt.Fprintf(w, "aegis attack paths: %s\n", res.Target)
	fmt.Fprintf(w, "chains: %d\n\n", len(findings))
	for _, f := range findings {
		sev := strings.ToUpper(string(f.Severity))
		fmt.Fprintf(w, "%s %s — %s\n", sev, f.RuleID, f.Title)
		fmt.Fprintf(w, "%s\n", renderPathASCII(f))
		fmt.Fprintf(w, "---\n\n")
	}
	if len(findings) == 0 {
		fmt.Fprintf(w, "No complete attack chains found.\n")
	}
	return nil
}

// filterPathFindings keeps only findings with a non-empty Path.
func filterPathFindings(fs []ir.Finding) []ir.Finding {
	var out []ir.Finding
	for _, f := range fs {
		if len(f.Path) > 0 {
			out = append(out, f)
		}
	}
	return out
}

// renderPathASCII draws a finding's Path as an ASCII chain diagram.
func renderPathASCII(f ir.Finding) string {
	var sb strings.Builder
	sb.WriteString("INTERNET\n")
	for _, step := range f.Path {
		sb.WriteString("  │\n  ▼\n")
		fmt.Fprintf(&sb, "  %s\n", step.Resource)
		fmt.Fprintf(&sb, "    %s\n", step.Detail)
		if step.Span.File != "" {
			fmt.Fprintf(&sb, "    @ %s:%d\n", step.Span.File, step.Span.StartLine)
		}
	}
	return sb.String()
}

// complianceTags formats a finding's compliance mappings as stable
// "Framework:Control" tags, sorted and deduplicated, e.g.
// "CIS-AWS-1.5:2.1.1", "NIST-800-53:AC-4". Returns nil when the finding
// carries no mappings.
func complianceTags(refs []ir.ComplianceRef) []string {
	seen := map[string]bool{}
	var tags []string
	for _, r := range refs {
		for _, tag := range []string{r.Framework + ":" + r.Control, "framework:" + r.Framework} {
			if !seen[tag] {
				seen[tag] = true
				tags = append(tags, tag)
			}
		}
	}
	sort.Strings(tags)
	return tags
}

// findingTags returns the full SARIF tag set for a finding: severity tag
// always, plus framework and Framework:Control tags when mapped. Every
// rule and result therefore carries tags, mapped or not.
func findingTags(f ir.Finding) []string {
	return mergeTags([]string{"security", "severity:" + string(f.Severity)}, complianceTags(f.Compliance))
}

// mergeTags returns the sorted, deduplicated union of two tag lists.
func mergeTags(a, b []string) []string {
	seen := map[string]bool{}
	var out []string
	for _, t := range append(a, b...) {
		if !seen[t] {
			seen[t] = true
			out = append(out, t)
		}
	}
	sort.Strings(out)
	return out
}

// sarifFingerprint returns a stable fingerprint for a finding, as a
// SHA-256 hex of rule ID + resource + file + line. The same finding
// always yields the same fingerprint, so SARIF consumers (e.g. GitHub
// code scanning) can dedupe results across runs.
func sarifFingerprint(f ir.Finding) string {
	sum := sha256.Sum256([]byte(strings.Join([]string{
		f.RuleID,
		f.Resource,
		f.Evidence.Attribute,
		f.Evidence.Span.File,
		fmt.Sprintf("%d", f.Evidence.Span.StartLine),
	}, "\x00")))
	return fmt.Sprintf("%x", sum)
}

// sarifFingerprintV2 omits the line number so alert identity survives
// unrelated edits above the finding.
func sarifFingerprintV2(f ir.Finding) string {
	sum := sha256.Sum256([]byte(strings.Join([]string{
		f.RuleID,
		f.Resource,
		f.Evidence.Attribute,
		f.Evidence.Span.File,
	}, "\x00")))
	return fmt.Sprintf("%x", sum)
}

// securitySeverity maps Aegis severity to the numeric string GitHub
// code scanning uses to display and sort alert severity.
func securitySeverity(s ir.Severity) string {
	switch s {
	case ir.SeverityCritical:
		return "9.5"
	case ir.SeverityHigh:
		return "8.0"
	case ir.SeverityMedium:
		return "5.5"
	case ir.SeverityLow:
		return "2.0"
	default:
		return "1.0"
	}
}

// sarifURI normalizes a span file path for SARIF consumers: forward
// slashes, no leading ./, and absolute paths relativized against the
// working directory when possible so GitHub can match repo files.
func sarifURI(file string) string {
	uri := strings.ReplaceAll(file, "\\", "/")
	uri = strings.TrimPrefix(uri, "./")
	if strings.HasPrefix(uri, "/") {
		if wd, err := os.Getwd(); err == nil {
			if rel, err := filepath.Rel(wd, uri); err == nil && !strings.HasPrefix(rel, "..") {
				uri = strings.ReplaceAll(rel, "\\", "/")
			}
		}
	}
	if uri == "" {
		uri = "unknown"
	}
	return uri
}

func clampMin1(n int) int {
	if n < 1 {
		return 1
	}
	return n
}

// WriteSARIF writes a valid SARIF 2.1.0 log. Rules are derived from the
// findings' rule IDs (deduplicated); every result carries ruleId, level,
// message and a physical location with region. Results also carry a
// stable partialFingerprints entry ("aegis/v1") and, when the finding
// maps to compliance controls, properties.tags with "Framework:Control"
// entries; rule metadata carries the union of its findings' tags.
func buildSARIFLog(res ir.ScanResult) sarifLog {
	findings := redactFindings(res.Findings)

	seen := map[string]bool{}
	ruleTags := map[string][]string{}
	var rules []sarifRule
	var results []sarifResult
	for _, f := range findings {
		tags := findingTags(f)
		if !seen[f.RuleID] {
			seen[f.RuleID] = true
			helpText := f.Description
			if f.Remediation != "" {
				helpText += "\n\nHow to fix:\n" + f.Remediation
			}
			helpURI := ""
			if len(f.References) > 0 {
				helpURI = f.References[0]
			}
			props := map[string]any{"severity": string(f.Severity), "security-severity": securitySeverity(f.Severity), "tags": tags}
			rules = append(rules, sarifRule{
				ID:                   f.RuleID,
				Name:                 f.Title,
				ShortDescription:     sarifMessage{Text: f.Title},
				FullDescription:      sarifMessage{Text: f.Description},
				DefaultConfiguration: sarifDefaultConfig{Level: sarifLevel(f.Severity)},
				Help:                 sarifMessage{Text: helpText},
				HelpURI:              helpURI,
				Properties:           props,
			})
			ruleTags[f.RuleID] = tags
		} else {
			// A rule can fire on several resources mapped to different
			// controls; the rule metadata carries the union.
			ruleTags[f.RuleID] = mergeTags(ruleTags[f.RuleID], tags)
		}
		span := f.Evidence.Span
		result := sarifResult{
			RuleID:  f.RuleID,
			Level:   sarifLevel(f.Severity),
			Message: sarifMessage{Text: fmt.Sprintf("%s (%s)", f.Title, f.Resource)},
			Locations: []sarifLocation{{
				PhysicalLocation: sarifPhysical{
					ArtifactLocation: sarifArtifact{URI: sarifURI(span.File)},
					Region: sarifRegion{
						StartLine:   clampMin1(span.StartLine),
						StartColumn: clampMin1(span.StartCol),
						EndLine:     span.EndLine,
						EndColumn:   span.EndCol,
					},
				},
			}},
			PartialFingerprints: map[string]string{"aegis/v1": sarifFingerprint(f), "aegis/v2": sarifFingerprintV2(f)},
		}
		result.Properties = map[string]any{"severity": string(f.Severity), "tags": tags}
		results = append(results, result)
	}
	// Apply the unioned tags to rule metadata (rules built before later
	// findings of the same rule were seen need the merged set).
	for i, r := range rules {
		rules[i].Properties["tags"] = ruleTags[r.ID]
	}
	if rules == nil {
		rules = []sarifRule{}
	}
	if results == nil {
		results = []sarifResult{}
	}
	return sarifLog{
		Schema:  "https://json.schemastore.org/sarif-2.1.0.json",
		Version: "2.1.0",
		Runs: []sarifRun{{
			Tool: sarifTool{Driver: sarifDriver{
				Name:           "aegis",
				Version:        Version,
				InformationURI: "https://github.com/aeagisenginesec/aegis-engine",
				Rules:          rules,
			}},
			Results: results,
		}},
	}
}

func WriteSARIF(w io.Writer, res ir.ScanResult) error {
	enc := json.NewEncoder(w)
	enc.SetIndent("", "  ")
	return enc.Encode(buildSARIFLog(res))
}

// SARIFChunk is one chunk file written by WriteSARIFChunks.
type SARIFChunk struct {
	File     string `json:"file"`
	Category string `json:"category"`
	Results  int    `json:"results"`
}

// WriteSARIFChunks splits the SARIF log into chunk files of at most
// size results each (GitHub code scanning ignores results past 5,000
// per upload), writing aegis-chunk-NN.sarif files plus a chunks.json
// manifest into dir. Each chunk is a complete SARIF log carrying only
// the rules its results reference. Chunk result counts always sum to
// the full result count. An empty scan still yields one empty chunk.
func WriteSARIFChunks(dir string, res ir.ScanResult, size int) ([]SARIFChunk, error) {
	if size <= 0 {
		return nil, fmt.Errorf("sarif chunk size must be positive, got %d", size)
	}
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return nil, err
	}
	log := buildSARIFLog(res)
	run := log.Runs[0]
	ruleByID := map[string]sarifRule{}
	for _, r := range run.Tool.Driver.Rules {
		ruleByID[r.ID] = r
	}
	var parts [][]sarifResult
	for i := 0; i < len(run.Results); i += size {
		end := i + size
		if end > len(run.Results) {
			end = len(run.Results)
		}
		parts = append(parts, run.Results[i:end])
	}
	if len(parts) == 0 {
		parts = [][]sarifResult{{}}
	}
	var chunks []SARIFChunk
	for i, part := range parts {
		seen := map[string]bool{}
		var rules []sarifRule
		for _, r := range part {
			if !seen[r.RuleID] {
				seen[r.RuleID] = true
				rules = append(rules, ruleByID[r.RuleID])
			}
		}
		if rules == nil {
			rules = []sarifRule{}
		}
		if part == nil {
			part = []sarifResult{}
		}
		chunk := sarifLog{
			Schema:  log.Schema,
			Version: log.Version,
			Runs: []sarifRun{{
				Tool: sarifTool{Driver: sarifDriver{
					Name:           run.Tool.Driver.Name,
					Version:        run.Tool.Driver.Version,
					InformationURI: run.Tool.Driver.InformationURI,
					Rules:          rules,
				}},
				Results: part,
			}},
		}
		name := fmt.Sprintf("aegis-chunk-%02d.sarif", i+1)
		f, err := os.Create(filepath.Join(dir, name))
		if err != nil {
			return nil, err
		}
		enc := json.NewEncoder(f)
		enc.SetIndent("", "  ")
		err = enc.Encode(chunk)
		cerr := f.Close()
		if err != nil {
			return nil, err
		}
		if cerr != nil {
			return nil, cerr
		}
		chunks = append(chunks, SARIFChunk{File: name, Category: fmt.Sprintf("aegis-chunk-%02d", i+1), Results: len(part)})
	}
	manifest, err := json.MarshalIndent(map[string]any{"chunks": chunks, "total_results": len(run.Results), "chunk_size": size}, "", "  ")
	if err != nil {
		return nil, err
	}
	if err := os.WriteFile(filepath.Join(dir, "chunks.json"), append(manifest, '\n'), 0o644); err != nil {
		return nil, err
	}
	return chunks, nil
}

// TextOptions controls WriteText rendering.
type TextOptions struct {
	// Color enables ANSI colors for severity. The CLI enables it when
	// stdout is a terminal (see --color); it stays off when piped so
	// redirected output remains plain text.
	Color bool
}

// ansi wraps s in an ANSI color sequence when color is enabled.
func ansi(color bool, code, s string) string {
	if !color {
		return s
	}
	return "\x1b[" + code + "m" + s + "\x1b[0m"
}

// severityColor returns the ANSI code for a severity level.
func severityColor(sev ir.Severity) string {
	switch sev {
	case ir.SeverityCritical:
		return "1;91" // bold bright red
	case ir.SeverityHigh:
		return "38;5;208" // orange (256-color)
	case ir.SeverityMedium:
		return "33" // yellow
	case ir.SeverityLow:
		return "32" // green
	default:
		return "0"
	}
}

// WriteText writes the human-readable report. One finding per entry:
//
//	SEVERITY rule-id file:line — title
//	  evidence: attribute = "actual" (expected "expected") in resource.address
//
// followed by a summary line and any diagnostics.
func WriteText(w io.Writer, res ir.ScanResult) error {
	return WriteTextWithOptions(w, res, TextOptions{})
}

// WriteTextWithOptions writes the human-readable report. Findings are
// grouped severity-first (critical, high, medium, low), each rendered as
// a card separated from the next by a blank line. When opts.Color is set,
// severity headers, rollup counts and rule IDs are ANSI-colored.
func WriteTextWithOptions(w io.Writer, res ir.ScanResult, opts TextOptions) error {
	findings := redactFindings(res.Findings)
	s := summarize(res)

	fmt.Fprintf(w, "Aegis %s - scan: %s\n", Version, res.Target)
	fmt.Fprintf(w, "================================================================\n")
	c := res.Completeness
	if c.FilesDiscovered > 0 {
		fmt.Fprintf(w, "  files:     %d discovered, %d parsed",
			c.FilesDiscovered, c.FilesParsed)
		if c.FilesSkipped > 0 {
			fmt.Fprintf(w, ", %d skipped", c.FilesSkipped)
		}
		if c.FilesFailed > 0 {
			fmt.Fprintf(w, ", %d FAILED", c.FilesFailed)
		}
		fmt.Fprintf(w, "\n")
	}
	fmt.Fprintf(w, "  resources: %d\n", res.Resources)
	fmt.Fprintf(w, "  findings:  %d  (%s %d, %s %d, %s %d, %s %d)\n",
		s.Findings,
		ansi(opts.Color, severityColor(ir.SeverityCritical), "critical"), s.Critical,
		ansi(opts.Color, severityColor(ir.SeverityHigh), "high"), s.High,
		ansi(opts.Color, severityColor(ir.SeverityMedium), "medium"), s.Medium,
		ansi(opts.Color, severityColor(ir.SeverityLow), "low"), s.Low)
	fmt.Fprintf(w, "================================================================\n")
	if !c.Complete() && c.FilesDiscovered > 0 {
		fmt.Fprintf(w, "WARNING: incomplete scan - %d file(s) could not be parsed. "+
			"\"0 findings\" does not mean \"clean\".\n", c.FilesFailed)
		for _, f := range c.Files {
			if f.Status == "failed" {
				fmt.Fprintf(w, "  failed: %s (%s)\n", f.Path, f.Reason)
			}
		}
	}

	// Group findings by severity, most severe first.
	ordered := []ir.Severity{
		ir.SeverityCritical, ir.SeverityHigh, ir.SeverityMedium, ir.SeverityLow,
	}
	seen := map[ir.Severity]bool{}
	var rest []ir.Finding
	groups := map[ir.Severity][]ir.Finding{}
	for _, f := range findings {
		known := false
		for _, sev := range ordered {
			if f.Severity == sev {
				known = true
				break
			}
		}
		if known {
			groups[f.Severity] = append(groups[f.Severity], f)
			seen[f.Severity] = true
		} else {
			rest = append(rest, f)
		}
	}
	for _, sev := range ordered {
		fs := groups[sev]
		if len(fs) == 0 {
			continue
		}
		fmt.Fprintf(w, "\n%s\n", ansi(opts.Color, severityColor(sev),
			fmt.Sprintf("%s (%d)", strings.ToUpper(string(sev)), len(fs))))
		fmt.Fprintf(w, "----------------------------------------------------------------\n")
		for _, f := range fs {
			writeTextFinding(w, f, opts)
		}
	}
	if len(rest) > 0 {
		fmt.Fprintf(w, "\n%s\n", ansi(opts.Color, "1", fmt.Sprintf("OTHER (%d)", len(rest))))
		fmt.Fprintf(w, "----------------------------------------------------------------\n")
		for _, f := range rest {
			writeTextFinding(w, f, opts)
		}
	}
	if len(res.Diagnostics) > 0 {
		fmt.Fprintf(w, "\ndiagnostics: %d\n", len(res.Diagnostics))
		for _, d := range res.Diagnostics {
			fmt.Fprintf(w, "  [%s] %s:%d - %s\n", d.Level, d.Span.File, d.Span.StartLine, d.Message)
		}
	}
	if cs := res.ComplianceSummary; cs != nil {
		writeComplianceSummaryLine(w, cs)
	}
	for _, cs := range res.ComplianceSummaries {
		writeComplianceSummaryLine(w, cs)
	}
	return nil
}

// writeComplianceSummaryLine renders one framework's pass/fail posture.
func writeComplianceSummaryLine(w io.Writer, cs *ir.ComplianceSummary) {
	fmt.Fprintf(w, "\ncompliance %s: %d/%d controls passing", cs.Framework, cs.ControlsPassing, cs.ControlsTotal)
	if cs.ControlsFailing > 0 {
		fmt.Fprintf(w, " - FAILING: %s", strings.Join(cs.FailedControls, ", "))
	}
	fmt.Fprintf(w, "\n")
}

// wrapField renders "    label: value" wrapped to width columns, with a
// hanging indent on continuation lines so wrapped text stays scannable.
func wrapField(label, value string, width int) []string {
	prefix := "    " + label + ": "
	hanging := "    " + strings.Repeat(" ", len(label)+2)
	words := strings.Fields(value)
	var lines []string
	cur := prefix
	for _, wd := range words {
		if len(cur) > len(prefix) && len(cur)+1+len(wd) > width {
			lines = append(lines, cur)
			cur = hanging + wd
		} else {
			if len(cur) > len(prefix) {
				cur += " "
			}
			cur += wd
		}
	}
	lines = append(lines, cur)
	return lines
}

// writeTextFinding renders one finding as a compact card, followed by a
// blank line so cards never run together. Each card answers: what (rule +
// title), where (file:line + resource), why it matters (plain-language
// description), what was found vs. expected, and how to fix it.
func writeTextFinding(w io.Writer, f ir.Finding, opts TextOptions) {
	ev := f.Evidence
	loc := ev.Span.File
	if ev.Span.StartLine > 0 {
		loc = fmt.Sprintf("%s:%d", loc, ev.Span.StartLine)
	}
	fmt.Fprintf(w, "  %s  %s\n", ansi(opts.Color, "1", f.RuleID), f.Title)
	fmt.Fprintf(w, "    %s  %s\n", loc, f.Resource)
	if f.Description != "" {
		for _, line := range wrapField("why", f.Description, 100) {
			fmt.Fprintln(w, line)
		}
	}
	evidence := ev.Actual
	if ev.Attribute != "" {
		evidence = ev.Attribute + " = " + evidence
	}
	for _, line := range wrapField("evidence", evidence, 100) {
		fmt.Fprintln(w, line)
	}
	if ev.Expected != "" {
		for _, line := range wrapField("expected", ev.Expected, 100) {
			fmt.Fprintln(w, line)
		}
	}
	if len(f.Compliance) > 0 {
		fmt.Fprintf(w, "    compliance:")
		for _, cc := range f.Compliance {
			fmt.Fprintf(w, " %s:%s", cc.Framework, cc.Control)
		}
		fmt.Fprintf(w, "\n")
	}
	if len(f.Path) > 0 {
		fmt.Fprintf(w, "    attack path:\n")
		for _, step := range f.Path {
			fmt.Fprintf(w, "      -> %s - %s\n", step.Resource, step.Detail)
		}
	}
	if f.Remediation != "" {
		lines := strings.Split(strings.TrimSpace(f.Remediation), "\n")
		fmt.Fprintf(w, "    fix: %s\n", strings.TrimSpace(lines[0]))
		for _, line := range lines[1:] {
			fmt.Fprintf(w, "         %s\n", strings.TrimRight(line, " \t"))
		}
	}
	if len(f.References) > 0 {
		for _, ref := range f.References {
			fmt.Fprintf(w, "    see: %s\n", ref)
		}
	}
	fmt.Fprintf(w, "\n")
}
