package pqc

import (
	"testing"

	"aegis/internal/ir"
)

func ks(s string) ir.Value { return ir.Value{Raw: s, Known: true} }
func kb(b bool) ir.Value   { return ir.Value{Raw: b, Known: true} }
func ku() ir.Value         { return ir.Value{Known: false} }
func res(typ, name string, attrs map[string]ir.Value) ir.Resource {
	return ir.Resource{Type: typ, Name: name, Attributes: attrs}
}

func TestRulesInOrderAndNeverCritical(t *testing.T) {
	rules := Rules()
	if len(rules) != 7 {
		t.Fatalf("want 7 PQC rules, got %d", len(rules))
	}
	for i, r := range rules {
		want := "AEGIS-PQC-00" + string(rune('1'+i))
		if r.ID() != want {
			t.Errorf("rule %d id = %s, want %s", i, r.ID(), want)
		}
		if r.Severity() == ir.SeverityCritical {
			t.Errorf("%s must never be critical", r.ID())
		}
	}
}

func TestPQC001InternetFacingOnly(t *testing.T) {
	lb := res("aws_lb", "web", map[string]ir.Value{})
	listener := res("aws_lb_listener", "https", map[string]ir.Value{
		"protocol":          ks("HTTPS"),
		"ssl_policy":        ks("ELBSecurityPolicy-TLS13-1-2-2021-06"),
		"load_balancer_arn": {Known: false, Ref: "aws_lb.web.arn"},
	})
	if got := rulePQC001.CheckAll([]ir.Resource{lb, listener}); len(got) != 1 {
		t.Fatalf("internet-facing TLS13 listener: want 1 finding, got %d", len(got))
	}
	internal := res("aws_lb", "web", map[string]ir.Value{"internal": kb(true)})
	if got := rulePQC001.CheckAll([]ir.Resource{internal, listener}); len(got) != 0 {
		t.Fatalf("internal listener: want 0 findings, got %d", len(got))
	}
	unknown := res("aws_lb", "web", map[string]ir.Value{"internal": ku()})
	if got := rulePQC001.CheckAll([]ir.Resource{unknown, listener}); len(got) != 0 {
		t.Fatalf("unknown exposure: want 0 findings, got %d", len(got))
	}
}

func TestPQC002CeilingOnly(t *testing.T) {
	bad := res("aws_lb_listener", "https", map[string]ir.Value{
		"protocol": ks("HTTPS"), "ssl_policy": ks("ELBSecurityPolicy-TLS-1-2-2017-01"),
	})
	got := rulePQC002.CheckAll([]ir.Resource{bad})
	if len(got) != 1 || got[0].Severity != ir.SeverityHigh {
		t.Fatalf("TLS 1.2 ceiling: want 1 high finding, got %+v", got)
	}
	good := res("aws_lb_listener", "https", map[string]ir.Value{
		"protocol": ks("HTTPS"), "ssl_policy": ks("ELBSecurityPolicy-TLS13-1-2-2021-06"),
	})
	if got := rulePQC002.CheckAll([]ir.Resource{good}); len(got) != 0 {
		t.Fatalf("TLS13 policy: want 0 findings, got %d", len(got))
	}
	api := res("aws_api_gateway_domain_name", "api", map[string]ir.Value{
		"security_policy": ks("TLS_1_2"),
	})
	if got := rulePQC002.CheckAll([]ir.Resource{api}); len(got) != 1 {
		t.Fatalf("API Gateway TLS_1_2: want 1 finding, got %d", len(got))
	}
}

func TestPQC003CertClassical(t *testing.T) {
	r := res("aws_acm_certificate", "cert", map[string]ir.Value{"key_algorithm": ks("RSA_2048")})
	if got := rulePQC003.Check(r); len(got) != 1 {
		t.Fatalf("RSA cert: want 1, got %d", len(got))
	}
	r.Attributes["key_algorithm"] = ku()
	if got := rulePQC003.Check(r); len(got) != 0 {
		t.Fatalf("unknown algorithm: want 0, got %d", len(got))
	}
}

func TestPQC004KMS(t *testing.T) {
	r := res("aws_kms_key", "signing", map[string]ir.Value{"customer_master_key_spec": ks("ECC_NIST_P256")})
	if got := rulePQC004.Check(r); len(got) != 1 {
		t.Fatalf("ECC KMS: want 1, got %d", len(got))
	}
	absent := res("aws_kms_key", "data", map[string]ir.Value{})
	if got := rulePQC004.Check(absent); len(got) != 0 {
		t.Fatalf("absent spec is symmetric default: want 0, got %d", len(got))
	}
	sym := res("aws_kms_key", "data", map[string]ir.Value{"customer_master_key_spec": ks("SYMMETRIC_DEFAULT")})
	if got := rulePQC004.Check(sym); len(got) != 0 {
		t.Fatalf("symmetric KMS: want 0, got %d", len(got))
	}
}

func TestPQC005SSH(t *testing.T) {
	key := res("aws_key_pair", "admin", map[string]ir.Value{"public_key": ks("ssh-rsa AAAAB3 example")})
	if got := rulePQC005.Check(key); len(got) != 1 {
		t.Fatalf("ssh-rsa key pair: want 1, got %d", len(got))
	}
	ed := res("aws_key_pair", "admin", map[string]ir.Value{"public_key": ks("ssh-ed25519 AAAAC3 example")})
	if got := rulePQC005.Check(ed); len(got) != 0 {
		t.Fatalf("ed25519 key pair: want 0, got %d", len(got))
	}
	inst := res("aws_instance", "web", map[string]ir.Value{
		"user_data": ks("#!/bin/bash\necho 'KexAlgorithms curve25519-sha256' >> /etc/ssh/sshd_config\n"),
	})
	if got := rulePQC005.Check(inst); len(got) != 1 {
		t.Fatalf("classical KexAlgorithms pin: want 1, got %d", len(got))
	}
	hybrid := res("aws_instance", "web", map[string]ir.Value{
		"user_data": ks("KexAlgorithms sntrup761x25519-sha512,curve25519-sha256\n"),
	})
	if got := rulePQC005.Check(hybrid); len(got) != 0 {
		t.Fatalf("hybrid KexAlgorithms: want 0, got %d", len(got))
	}
}

func TestPQC006VPN(t *testing.T) {
	r := res("aws_vpn_connection", "site", map[string]ir.Value{
		"tunnel1_phase1_dh_group_numbers": {Raw: []ir.Value{{Raw: float64(20), Known: true}}, Known: true},
	})
	got := rulePQC006.Check(r)
	if len(got) != 1 {
		t.Fatalf("VPN DH group: want 1, got %d", len(got))
	}
	if got[0].Evidence.Actual != "DH groups 20" {
		t.Errorf("actual = %q, want DH groups 20", got[0].Evidence.Actual)
	}
	absent := res("aws_vpn_connection", "site", map[string]ir.Value{})
	if got := rulePQC006.Check(absent); len(got) != 0 {
		t.Fatalf("absent DH groups: want 0, got %d", len(got))
	}
}

func TestPQC007Signer(t *testing.T) {
	r := res("aws_signer_signing_profile", "lambda", map[string]ir.Value{
		"platform_id": ks("AWSLambda-SHA384-ECDSA"),
	})
	if got := rulePQC007.Check(r); len(got) != 1 {
		t.Fatalf("ECDSA signer: want 1, got %d", len(got))
	}
}

func TestPQC001Branches(t *testing.T) {
	lb := res("aws_lb", "web", map[string]ir.Value{})
	mk := func(attrs map[string]ir.Value) ir.Resource {
		base := map[string]ir.Value{
			"protocol":          ks("HTTPS"),
			"load_balancer_arn": {Known: false, Ref: "aws_lb.web.arn"},
		}
		for k, v := range attrs {
			base[k] = v
		}
		return res("aws_lb_listener", "https", base)
	}
	cases := []struct {
		name string
		res  ir.Resource
		want int
	}{
		{"absent policy fires", mk(nil), 1},
		{"hybrid policy silent", mk(map[string]ir.Value{"ssl_policy": ks("ELBSecurityPolicy-TLS13-MLKEM-2026")}), 0},
		{"unknown policy silent", mk(map[string]ir.Value{"ssl_policy": ku()}), 0},
		{"http listener silent", mk(map[string]ir.Value{"protocol": ks("HTTP")}), 0},
		{"missing protocol silent", res("aws_lb_listener", "x", map[string]ir.Value{
			"load_balancer_arn": {Known: false, Ref: "aws_lb.web.arn"}}), 0},
		{"no lb ref silent", res("aws_lb_listener", "x", map[string]ir.Value{"protocol": ks("TLS")}), 0},
		{"bad lb ref silent", mk(map[string]ir.Value{"load_balancer_arn": {Known: false, Ref: "aws_lb"}}), 0},
		{"unknown lb silent", mk(map[string]ir.Value{"load_balancer_arn": {Known: false, Ref: "aws_lb.other.arn"}}), 0},
	}
	for _, c := range cases {
		if got := rulePQC001.CheckAll([]ir.Resource{lb, c.res}); len(got) != c.want {
			t.Errorf("%s: want %d, got %d", c.name, c.want, len(got))
		}
	}
	if got := rulePQC001.Check(mk(nil)); got != nil {
		t.Errorf("single Check must be nil for cross-resource rule, got %v", got)
	}
	if got := rulePQC002.Check(mk(nil)); got != nil {
		t.Errorf("single Check must be nil for cross-resource rule, got %v", got)
	}
}

func TestPQC002Branches(t *testing.T) {
	internal := res("aws_lb", "web", map[string]ir.Value{"internal": kb(true)})
	listener := res("aws_lb_listener", "https", map[string]ir.Value{
		"protocol":          ks("HTTPS"),
		"ssl_policy":        ks("ELBSecurityPolicy-FS-1-2-Res-2019-08"),
		"load_balancer_arn": {Known: false, Ref: "aws_lb.web.arn"},
	})
	got := rulePQC002.CheckAll([]ir.Resource{internal, listener})
	if len(got) != 1 || got[0].Severity != ir.SeverityMedium {
		t.Fatalf("internal ceiling: want 1 medium, got %+v", got)
	}
	nested := res("aws_apigatewayv2_domain_name", "api", map[string]ir.Value{
		"domain_name_configuration": {Known: true, Raw: []ir.Value{
			{Known: true, Raw: map[string]ir.Value{"security_policy": ks("TLS_1_2")}},
		}},
	})
	if got := rulePQC002.CheckAll([]ir.Resource{nested}); len(got) != 1 {
		t.Fatalf("nested apigatewayv2 ceiling: want 1, got %d", len(got))
	}
	for _, policy := range []string{"ELBSecurityPolicy-TLS-1-3-2025", "TLS1.2-only", "custom"} {
		r := res("aws_lb_listener", "https", map[string]ir.Value{"ssl_policy": ks(policy)})
		want := 0
		if policy == "TLS1.2-only" {
			want = 1
		}
		if got := rulePQC002.CheckAll([]ir.Resource{r}); len(got) != want {
			t.Errorf("policy %s: want %d, got %d", policy, want, len(got))
		}
	}
	unknown := res("aws_lb_listener", "https", map[string]ir.Value{"ssl_policy": ku()})
	if got := rulePQC002.CheckAll([]ir.Resource{unknown}); len(got) != 0 {
		t.Errorf("unknown policy: want 0, got %d", len(got))
	}
	other := res("aws_s3_bucket", "b", map[string]ir.Value{"ssl_policy": ks("TLS_1_2")})
	if got := rulePQC002.CheckAll([]ir.Resource{other}); len(got) != 0 {
		t.Errorf("unrelated type: want 0, got %d", len(got))
	}
}

func TestPQC003K8sCertBranches(t *testing.T) {
	cert := func(algo ir.Value) ir.Resource {
		return res("k8s_Certificate", "tls", map[string]ir.Value{
			"spec": {Known: true, Raw: map[string]ir.Value{
				"privateKey": {Known: true, Raw: map[string]ir.Value{"algorithm": algo}},
			}},
		})
	}
	if got := rulePQC003.Check(cert(ks("ECDSA"))); len(got) != 1 {
		t.Fatalf("cert-manager ECDSA: want 1, got %d", len(got))
	}
	if got := rulePQC003.Check(cert(ks("Ed25519"))); len(got) != 0 {
		t.Fatalf("cert-manager Ed25519: want 0, got %d", len(got))
	}
	if got := rulePQC003.Check(cert(ku())); len(got) != 0 {
		t.Fatalf("cert-manager unknown: want 0, got %d", len(got))
	}
	for name, r := range map[string]ir.Resource{
		"no spec":      res("k8s_Certificate", "tls", map[string]ir.Value{}),
		"spec unknown": res("k8s_Certificate", "tls", map[string]ir.Value{"spec": ku()}),
		"no privateKey": res("k8s_Certificate", "tls", map[string]ir.Value{
			"spec": {Known: true, Raw: map[string]ir.Value{}}}),
		"privateKey unknown": res("k8s_Certificate", "tls", map[string]ir.Value{
			"spec": {Known: true, Raw: map[string]ir.Value{"privateKey": ku()}}}),
		"no algorithm": res("k8s_Certificate", "tls", map[string]ir.Value{
			"spec": {Known: true, Raw: map[string]ir.Value{
				"privateKey": {Known: true, Raw: map[string]ir.Value{}}}}}),
	} {
		if got := rulePQC003.Check(r); len(got) != 0 {
			t.Errorf("%s: want 0, got %d", name, len(got))
		}
	}
	acm := res("aws_acm_certificate", "cert", map[string]ir.Value{"key_algorithm": ks("EC_prime256v1")})
	if got := rulePQC003.Check(acm); len(got) != 1 {
		t.Errorf("ACM EC cert: want 1, got %d", len(got))
	}
}

func TestPQC004Branches(t *testing.T) {
	for name, attrs := range map[string]map[string]ir.Value{
		"key_spec RSA":   {"key_spec": ks("RSA_4096")},
		"SM2":            {"customer_master_key_spec": ks("SM2")},
		"lowercase spec": {"key_spec": ks("ecc_nist_p384")},
	} {
		if got := rulePQC004.Check(res("aws_kms_key", "k", attrs)); len(got) != 1 {
			t.Errorf("%s: want 1, got %d", name, len(got))
		}
	}
	unknown := res("aws_kms_key", "k", map[string]ir.Value{"customer_master_key_spec": ku()})
	if got := rulePQC004.Check(unknown); len(got) != 0 {
		t.Errorf("unknown spec: want 0, got %d", len(got))
	}
	hmac := res("aws_kms_key", "k", map[string]ir.Value{"key_spec": ks("HMAC_256")})
	if got := rulePQC004.Check(hmac); len(got) != 0 {
		t.Errorf("HMAC spec: want 0, got %d", len(got))
	}
}

func TestPQC005Branches(t *testing.T) {
	ecdsa := res("aws_key_pair", "admin", map[string]ir.Value{"public_key": ks("ecdsa-sha2-nistp256 AAAAE2 example")})
	if got := rulePQC005.Check(ecdsa); len(got) != 1 {
		t.Errorf("ecdsa key pair: want 1, got %d", len(got))
	}
	unknown := res("aws_key_pair", "admin", map[string]ir.Value{"public_key": ku()})
	if got := rulePQC005.Check(unknown); len(got) != 0 {
		t.Errorf("unknown public key: want 0, got %d", len(got))
	}
	tmpl := res("aws_launch_template", "web", map[string]ir.Value{
		"user_data_base64": {Known: false, Template: "KexAlgorithms diffie-hellman-group14-sha256\n"},
	})
	if got := rulePQC005.Check(tmpl); len(got) != 1 {
		t.Errorf("template KexAlgorithms pin: want 1, got %d", len(got))
	}
	mlkem := res("aws_instance", "web", map[string]ir.Value{
		"user_data": ks("KexAlgorithms mlkem768x25519-sha256,curve25519-sha256\n"),
	})
	if got := rulePQC005.Check(mlkem); len(got) != 0 {
		t.Errorf("mlkem KexAlgorithms: want 0, got %d", len(got))
	}
	plain := res("aws_instance", "web", map[string]ir.Value{"user_data": ks("#!/bin/bash\nyum update -y\n")})
	if got := rulePQC005.Check(plain); len(got) != 0 {
		t.Errorf("no KexAlgorithms: want 0, got %d", len(got))
	}
	empty := res("aws_instance", "web", map[string]ir.Value{})
	if got := rulePQC005.Check(empty); len(got) != 0 {
		t.Errorf("no user data: want 0, got %d", len(got))
	}
}

func TestPQC006Branches(t *testing.T) {
	strGroups := res("aws_vpn_connection", "site", map[string]ir.Value{
		"tunnel2_phase2_dh_group_numbers": {Known: true, Raw: []ir.Value{ks("19"), ks("20")}},
	})
	got := rulePQC006.Check(strGroups)
	if len(got) != 1 || got[0].Evidence.Actual != "DH groups 19, 20" {
		t.Fatalf("string DH groups: want 1 finding with groups, got %+v", got)
	}
	empty := res("aws_vpn_connection", "site", map[string]ir.Value{
		"tunnel1_phase1_dh_group_numbers": {Known: true, Raw: []ir.Value{}},
	})
	if got := rulePQC006.Check(empty); len(got) != 0 {
		t.Errorf("empty DH list: want 0, got %d", len(got))
	}
	unknown := res("aws_vpn_connection", "site", map[string]ir.Value{
		"tunnel1_phase1_dh_group_numbers": ku(),
	})
	if got := rulePQC006.Check(unknown); len(got) != 0 {
		t.Errorf("unknown DH list: want 0, got %d", len(got))
	}
	nonScalar := res("aws_vpn_connection", "site", map[string]ir.Value{
		"tunnel1_phase1_dh_group_numbers": {Known: true, Raw: []ir.Value{{Known: true, Raw: true}}},
	})
	if got := rulePQC006.Check(nonScalar); len(got) != 0 {
		t.Errorf("non-scalar DH list: want 0, got %d", len(got))
	}
}

func TestPQC007Branches(t *testing.T) {
	rsa := res("aws_signer_signing_profile", "img", map[string]ir.Value{"platform_id": ks("Notation-OCI-SHA384-RSA")})
	if got := rulePQC007.Check(rsa); len(got) != 1 {
		t.Errorf("RSA signer: want 1, got %d", len(got))
	}
	unknown := res("aws_signer_signing_profile", "img", map[string]ir.Value{"platform_id": ku()})
	if got := rulePQC007.Check(unknown); len(got) != 0 {
		t.Errorf("unknown platform: want 0, got %d", len(got))
	}
	other := res("aws_signer_signing_profile", "img", map[string]ir.Value{"platform_id": ks("AWSLambda-SHA256")})
	if got := rulePQC007.Check(other); len(got) != 0 {
		t.Errorf("unmarked platform: want 0, got %d", len(got))
	}
}

func TestAppliesToAndEvidenceSpan(t *testing.T) {
	for _, r := range Rules() {
		if r.AppliesTo("aws_s3_bucket") {
			t.Errorf("%s must not apply to aws_s3_bucket", r.ID())
		}
		if r.Title() == "" || r.Description() == "" {
			t.Errorf("%s missing title or description", r.ID())
		}
	}
	span := ir.Span{File: "main.tf", StartLine: 3}
	if got := evidenceSpan(span, ir.Span{File: "other.tf"}); got != span {
		t.Errorf("evidenceSpan kept = %+v, want %+v", got, span)
	}
	fallback := ir.Span{File: "other.tf", StartLine: 1}
	if got := evidenceSpan(ir.Span{}, fallback); got != fallback {
		t.Errorf("evidenceSpan fallback = %+v, want %+v", got, fallback)
	}
}
