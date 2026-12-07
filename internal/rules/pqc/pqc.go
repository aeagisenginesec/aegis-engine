// Package pqc implements post-quantum cryptography inventory rules
// (AEGIS-PQC-001 to 007).
//
// Honesty contract: IaC rarely proves a provider does not negotiate a
// hybrid post-quantum group server-side. These rules therefore fire on
// classical algorithms and TLS ceilings named in IaC, worded as
// inventory and migration findings, never as proof of exploitability.
// Severities are never critical: RSA and ECC are not broken today.
// Unresolved attributes never fire, matching every other pack.
//
// Deferred from the 2026-12-07 draft, with reasons recorded in
// docs/audit/35_PQC_CHECKS.md: PQC-008 (no central-policy evidence in
// the IR), PQC-009 (data stores require symmetric KMS keys, so the
// premise is not deployable IaC), PQC-010 (CBOM is a report feature,
// not a rule).
package pqc

import (
	"sort"
	"strconv"
	"strings"

	"aegis/internal/ir"
)

// PackName identifies the post-quantum rule pack.
const PackName = "aegis-pqc"

// ruleMeta carries the boilerplate every PQC rule shares, so each rule
// type only defines its Check logic.
type ruleMeta struct {
	id       string
	title    string
	desc     string
	severity ir.Severity
	types    []string
}

func (m ruleMeta) ID() string            { return m.id }
func (m ruleMeta) Title() string         { return m.title }
func (m ruleMeta) Description() string   { return m.desc }
func (m ruleMeta) Severity() ir.Severity { return m.severity }
func (m ruleMeta) AppliesTo(resType string) bool {
	for _, t := range m.types {
		if t == resType {
			return true
		}
	}
	return false
}

// Rules returns every PQC rule in ID order.
func Rules() []ir.Rule {
	return []ir.Rule{
		rulePQC001, rulePQC002, rulePQC003, rulePQC004,
		rulePQC005, rulePQC006, rulePQC007,
	}
}

func getString(r ir.Resource, name string) (val string, span ir.Span, present, known bool) {
	v, ok := r.Attributes[name]
	if !ok {
		return "", ir.Span{}, false, false
	}
	s, kok := v.AsString()
	return s, v.Span, true, kok
}

func evidenceSpan(span, fallback ir.Span) ir.Span {
	if span.File != "" {
		return span
	}
	return fallback
}

func finding(rule ir.Rule, r ir.Resource, attr string, span ir.Span, actual, expected string) ir.Finding {
	return ir.Finding{
		RuleID:      rule.ID(),
		Title:       rule.Title(),
		Description: rule.Description(),
		Severity:    rule.Severity(),
		Resource:    r.Address(),
		Evidence: ir.Evidence{
			Attribute: attr,
			Span:      evidenceSpan(span, r.Span),
			Actual:    actual,
			Expected:  expected,
		},
	}
}

// one wraps a single finding as a result slice.
func one(rule ir.Rule, r ir.Resource, attr string, span ir.Span, actual, expected string) []ir.Finding {
	return []ir.Finding{finding(rule, r, attr, span, actual, expected)}
}

// attrFinding fires when the first present attribute among attrs is
// known and matches. Unresolved or absent attributes never fire.
func attrFinding(rule ir.Rule, r ir.Resource, attrs []string, expected string, match func(string) bool) []ir.Finding {
	for _, attr := range attrs {
		val, span, present, known := getString(r, attr)
		if !present {
			continue
		}
		if !known || !match(val) {
			return nil
		}
		return one(rule, r, attr, span, val, expected)
	}
	return nil
}

// nestedString walks nested map attributes, for example
// spec.privateKey.algorithm on a cert-manager Certificate.
func nestedString(r ir.Resource, path ...string) (string, ir.Span, bool) {
	v, ok := r.Attributes[path[0]]
	if !ok {
		return "", ir.Span{}, false
	}
	for _, key := range path[1:] {
		m, known := v.AsMap()
		if !known {
			return "", ir.Span{}, false
		}
		v, ok = m[key]
		if !ok {
			return "", ir.Span{}, false
		}
	}
	str, known := v.AsString()
	return str, v.Span, known
}

// containsAnyFold reports whether s contains any substring, case folded.
func containsAnyFold(s string, subs ...string) bool {
	upper := strings.ToUpper(s)
	for _, sub := range subs {
		if strings.Contains(upper, strings.ToUpper(sub)) {
			return true
		}
	}
	return false
}

// lbInternal maps load balancer address to its internal flag. Absent
// internal means internet-facing (provider default false). An
// unresolved internal flag is recorded as unknown and never assumed
// internet-facing.
func lbInternal(resources []ir.Resource) map[string]*bool {
	out := map[string]*bool{}
	for _, r := range resources {
		if r.Type != "aws_lb" && r.Type != "aws_alb" {
			continue
		}
		v, ok := r.Attributes["internal"]
		if !ok {
			f := false
			out[r.Address()] = &f
			continue
		}
		if b, known := v.AsBool(); known {
			out[r.Address()] = &b
		} else {
			out[r.Address()] = nil
		}
	}
	return out
}

// listenerExposure returns "internet-facing", "internal", or "" when
// exposure cannot be decided from the listener load_balancer_arn ref.
func listenerExposure(r ir.Resource, lbs map[string]*bool) string {
	v, ok := r.Attributes["load_balancer_arn"]
	if !ok || v.Ref == "" {
		return ""
	}
	parts := strings.Split(v.Ref, ".")
	if len(parts) < 2 {
		return ""
	}
	internal, found := lbs[parts[0]+"."+parts[1]]
	if !found || internal == nil {
		return ""
	}
	if *internal {
		return "internal"
	}
	return "internet-facing"
}

func sortedResources(resources []ir.Resource) []ir.Resource {
	out := append([]ir.Resource(nil), resources...)
	sort.Slice(out, func(i, j int) bool { return out[i].Address() < out[j].Address() })
	return out
}

func isTLSListener(r ir.Resource) bool {
	proto, _, present, known := getString(r, "protocol")
	if !present || !known {
		return false
	}
	p := strings.ToUpper(strings.TrimSpace(proto))
	return p == "HTTPS" || p == "TLS"
}

// ---------------------------------------------------------------------------
// AEGIS-PQC-001: internet-facing TLS with no PQC hybrid policy named in IaC
// ---------------------------------------------------------------------------

type tlsNoPQCHybrid struct{ ruleMeta }

var rulePQC001 = tlsNoPQCHybrid{ruleMeta{
	id:    "AEGIS-PQC-001",
	title: "Internet-facing TLS endpoint names no post-quantum hybrid policy",
	desc: "An internet-facing TLS listener whose ssl_policy names no hybrid " +
		"ML-KEM key exchange. IaC cannot prove what the provider negotiates " +
		"server-side, so this is an inventory finding: record the endpoint " +
		"in the cryptographic inventory and plan hybrid key exchange before " +
		"the NIST 2030 deprecation deadline.",
	severity: ir.SeverityMedium,
	types:    []string{"aws_lb_listener", "aws_alb_listener"},
}}

func (tlsNoPQCHybrid) Check(ir.Resource) []ir.Finding { return nil }

var _ ir.CrossResourceRule = rulePQC001

func (s tlsNoPQCHybrid) CheckAll(resources []ir.Resource) []ir.Finding {
	lbs := lbInternal(resources)
	var out []ir.Finding
	for _, r := range sortedResources(resources) {
		if !s.AppliesTo(r.Type) || !isTLSListener(r) {
			continue
		}
		if listenerExposure(r, lbs) != "internet-facing" {
			continue
		}
		policy, span, present, known := getString(r, "ssl_policy")
		if present && !known {
			continue
		}
		actual := "absent (provider default policy, no hybrid ML-KEM named)"
		if present {
			if containsAnyFold(policy, "MLKEM", "HYBRID", "PQ") {
				continue
			}
			actual = policy
		}
		out = append(out, finding(s, r, "ssl_policy", span, actual,
			"a hybrid ML-KEM capable TLS policy when the provider offers one, tracked in the cryptographic inventory until then"))
	}
	return out
}

// ---------------------------------------------------------------------------
// AEGIS-PQC-002: TLS 1.2 ceiling policy blocks TLS 1.3 and PQC groups
// ---------------------------------------------------------------------------

type tls12Ceiling struct{ ruleMeta }

var rulePQC002 = tls12Ceiling{ruleMeta{
	id:    "AEGIS-PQC-002",
	title: "TLS policy caps negotiation at TLS 1.2",
	desc: "A TLS policy whose name encodes a TLS 1.2 ceiling (for example " +
		"ELBSecurityPolicy-TLS-1-2-2017-01 or API Gateway TLS_1_2) cannot " +
		"negotiate TLS 1.3, which post-quantum hybrid key exchange requires. " +
		"Floor policies such as CloudFront minimum_protocol_version do not " +
		"fire: they permit newer versions.",
	severity: ir.SeverityHigh,
	types:    []string{"aws_lb_listener", "aws_alb_listener", "aws_api_gateway_domain_name", "aws_apigatewayv2_domain_name"},
}}

func (tls12Ceiling) Check(ir.Resource) []ir.Finding { return nil }

var _ ir.CrossResourceRule = rulePQC002

// tls12CeilingPolicy reports whether a policy name caps TLS at 1.2.
// TLS13-1-2 policies allow 1.3 and never fire.
func tls12CeilingPolicy(policy string) bool {
	p := strings.ToUpper(strings.TrimSpace(policy))
	if strings.Contains(p, "TLS13") || strings.Contains(p, "TLS-1-3") {
		return false
	}
	return strings.Contains(p, "TLS-1-2") || strings.Contains(p, "FS-1-2") ||
		p == "TLS_1_2" || strings.Contains(p, "TLS1.2-")
}

func (s tls12Ceiling) CheckAll(resources []ir.Resource) []ir.Finding {
	lbs := lbInternal(resources)
	var out []ir.Finding
	for _, r := range sortedResources(resources) {
		if !s.AppliesTo(r.Type) {
			continue
		}
		attr := "ssl_policy"
		if strings.Contains(r.Type, "api") {
			attr = "security_policy"
		}
		policy, span, present, known := getString(r, attr)
		if !present || !known || !tls12CeilingPolicy(policy) {
			// Nested domain_name_configuration block (apigatewayv2).
			if v, ok := r.Attributes["domain_name_configuration"]; ok {
				if blocks, kok := v.AsList(); kok {
					for _, b := range blocks {
						if m, mok := b.AsMap(); mok {
							if sv, sok := m["security_policy"]; sok {
								if str, sknown := sv.AsString(); sknown && tls12CeilingPolicy(str) {
									policy, span, present, known = str, sv.Span, true, true
								}
							}
						}
					}
				}
			}
			if !present || !known || !tls12CeilingPolicy(policy) {
				continue
			}
		}
		f := finding(s, r, attr, span, policy,
			"a TLS 1.3 capable policy (for example ELBSecurityPolicy-TLS13-1-2-2021-06)")
		if listenerExposure(r, lbs) == "internal" {
			f.Severity = ir.SeverityMedium
		}
		out = append(out, f)
	}
	return out
}

// ---------------------------------------------------------------------------
// AEGIS-PQC-003: certificate with classical key algorithm (inventory)
// ---------------------------------------------------------------------------

type certClassicalKey struct{ ruleMeta }

var rulePQC003 = certClassicalKey{ruleMeta{
	id:    "AEGIS-PQC-003",
	title: "Certificate uses a classical key algorithm",
	desc: "A certificate whose key algorithm is RSA or ECDSA. Certificate " +
		"validity is not present in IaC, so this is an inventory finding for " +
		"migration planning before the NIST 2030 deprecation deadline, not " +
		"a claim about expiry.",
	severity: ir.SeverityMedium,
	types:    []string{"aws_acm_certificate"},
}}

func classicalKeyAlgorithm(algo string) bool {
	a := strings.ToUpper(strings.TrimSpace(algo))
	return strings.HasPrefix(a, "RSA") || strings.HasPrefix(a, "EC_") ||
		a == "ECDSA" || strings.HasPrefix(a, "ECDSA") || strings.HasPrefix(a, "ECC")
}

func (s certClassicalKey) Check(r ir.Resource) []ir.Finding {
	const expected = "tracked in the cryptographic inventory with a post-quantum migration plan"
	if r.Type == "aws_acm_certificate" {
		return attrFinding(s, r, []string{"key_algorithm"}, expected, classicalKeyAlgorithm)
	}
	// cert-manager Certificate: spec.privateKey.algorithm
	algo, span, known := nestedString(r, "spec", "privateKey", "algorithm")
	if !known || !classicalKeyAlgorithm(algo) {
		return nil
	}
	return one(s, r, "spec.privateKey.algorithm", span, algo, expected)
}

// ---------------------------------------------------------------------------
// AEGIS-PQC-004: KMS key with classical asymmetric spec
// ---------------------------------------------------------------------------

type kmsClassicalAsymmetric struct{ ruleMeta }

var rulePQC004 = kmsClassicalAsymmetric{ruleMeta{
	id:    "AEGIS-PQC-004",
	title: "KMS key uses a classical asymmetric algorithm",
	desc: "An aws_kms_key whose key spec is RSA, ECC or SM2 is not quantum " +
		"resistant. Inventory it for migration before the NIST 2030 " +
		"deprecation deadline. An absent spec is SYMMETRIC_DEFAULT " +
		"(AES-256) and does not fire. Automatic rotation is not available " +
		"for asymmetric keys, so rotation is not part of this check.",
	severity: ir.SeverityMedium,
	types:    []string{"aws_kms_key"},
}}

func (s kmsClassicalAsymmetric) Check(r ir.Resource) []ir.Finding {
	return attrFinding(s, r,
		[]string{"customer_master_key_spec", "key_spec"},
		"tracked in the cryptographic inventory with a migration plan before 2030",
		func(spec string) bool {
			upper := strings.ToUpper(strings.TrimSpace(spec))
			return strings.HasPrefix(upper, "RSA_") || strings.HasPrefix(upper, "ECC_") || upper == "SM2"
		})
}

// ---------------------------------------------------------------------------
// AEGIS-PQC-005: SSH pinned to classical key exchange, or classical auth key
// ---------------------------------------------------------------------------

type sshClassicalKex struct{ ruleMeta }

var rulePQC005 = sshClassicalKex{ruleMeta{
	id:    "AEGIS-PQC-005",
	title: "SSH is pinned to classical cryptography",
	desc: "Explicit SSH configuration naming only classical key exchange " +
		"groups, or an aws_key_pair with an RSA or ECDSA public key. Absence " +
		"of KexAlgorithms does not fire: current OpenSSH defaults already " +
		"offer a hybrid post-quantum group. Only explicit pinning is evidence.",
	severity: ir.SeverityMedium,
	types:    []string{"aws_key_pair", "aws_instance", "aws_launch_template"},
}}

func (s sshClassicalKex) Check(r ir.Resource) []ir.Finding {
	if r.Type == "aws_key_pair" {
		pub, span, present, known := getString(r, "public_key")
		if !present || !known {
			return nil
		}
		lower := strings.ToLower(strings.TrimSpace(pub))
		if strings.HasPrefix(lower, "ssh-rsa") || strings.HasPrefix(lower, "ecdsa-") {
			keyType := strings.Fields(lower)[0]
			return one(s, r, "public_key", span, keyType,
				"an Ed25519 or post-quantum ready authentication key, tracked in the cryptographic inventory")
		}
		return nil
	}
	for _, attr := range []string{"user_data", "user_data_base64"} {
		v, ok := r.Attributes[attr]
		if !ok {
			continue
		}
		text, known := v.AsString()
		if !known {
			text = v.Template
		}
		if text == "" {
			continue
		}
		for _, line := range strings.Split(text, "\n") {
			trimmed := strings.TrimSpace(line)
			if !strings.Contains(strings.ToLower(trimmed), "kexalgorithms") {
				continue
			}
			lower := strings.ToLower(trimmed)
			if strings.Contains(lower, "sntrup761") || strings.Contains(lower, "mlkem") {
				return nil
			}
			return one(s, r, attr, v.Span, trimmed,
				"KexAlgorithms including a hybrid post-quantum group such as sntrup761x25519-sha512 or mlkem768x25519-sha256")
		}
	}
	return nil
}

// ---------------------------------------------------------------------------
// AEGIS-PQC-006: VPN tunnel with classical DH groups
// ---------------------------------------------------------------------------

type vpnClassicalDH struct{ ruleMeta }

var rulePQC006 = vpnClassicalDH{ruleMeta{
	id:    "AEGIS-PQC-006",
	title: "VPN tunnel uses classical Diffie-Hellman groups",
	desc: "An aws_vpn_connection naming Diffie-Hellman groups for IKE phase 1 " +
		"or phase 2. Every DH group AWS offers today is classical, so an " +
		"explicit list is inventory evidence for post-quantum migration " +
		"planning. Absent attributes do not fire in this version.",
	severity: ir.SeverityMedium,
	types:    []string{"aws_vpn_connection"},
}}

func (s vpnClassicalDH) Check(r ir.Resource) []ir.Finding {
	attrs := []string{
		"tunnel1_phase1_dh_group_numbers", "tunnel1_phase2_dh_group_numbers",
		"tunnel2_phase1_dh_group_numbers", "tunnel2_phase2_dh_group_numbers",
	}
	for _, attr := range attrs {
		v, ok := r.Attributes[attr]
		if !ok {
			continue
		}
		list, known := v.AsList()
		if !known || len(list) == 0 {
			continue
		}
		var groups []string
		for _, item := range list {
			switch raw := item.Raw.(type) {
			case float64:
				groups = append(groups, formatNumber(raw))
			case string:
				groups = append(groups, raw)
			}
		}
		if len(groups) == 0 {
			continue
		}
		return one(s, r, attr, v.Span,
			"DH groups "+strings.Join(groups, ", "),
			"tracked in the cryptographic inventory; prefer IKEv2 with a post-quantum key exchange when AWS offers one")
	}
	return nil
}

func formatNumber(f float64) string {
	return strconv.FormatFloat(f, 'f', -1, 64)
}

// ---------------------------------------------------------------------------
// AEGIS-PQC-007: signing profile with classical algorithm (inventory)
// ---------------------------------------------------------------------------

type signerClassical struct{ ruleMeta }

var rulePQC007 = signerClassical{ruleMeta{
	id:    "AEGIS-PQC-007",
	title: "Signing profile uses a classical signature algorithm",
	desc: "An aws_signer_signing_profile whose platform encodes an RSA or " +
		"ECDSA signature algorithm. Low severity inventory: signatures need " +
		"migration planning, but classical signatures are not broken today.",
	severity: ir.SeverityLow,
	types:    []string{"aws_signer_signing_profile"},
}}

func (s signerClassical) Check(r ir.Resource) []ir.Finding {
	return attrFinding(s, r, []string{"platform_id"},
		"tracked in the cryptographic inventory with a post-quantum signing migration plan",
		func(platform string) bool { return containsAnyFold(platform, "RSA", "ECDSA") })
}
