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
	if got := (tlsNoPQCHybrid{}).CheckAll([]ir.Resource{lb, listener}); len(got) != 1 {
		t.Fatalf("internet-facing TLS13 listener: want 1 finding, got %d", len(got))
	}
	internal := res("aws_lb", "web", map[string]ir.Value{"internal": kb(true)})
	if got := (tlsNoPQCHybrid{}).CheckAll([]ir.Resource{internal, listener}); len(got) != 0 {
		t.Fatalf("internal listener: want 0 findings, got %d", len(got))
	}
	unknown := res("aws_lb", "web", map[string]ir.Value{"internal": ku()})
	if got := (tlsNoPQCHybrid{}).CheckAll([]ir.Resource{unknown, listener}); len(got) != 0 {
		t.Fatalf("unknown exposure: want 0 findings, got %d", len(got))
	}
}

func TestPQC002CeilingOnly(t *testing.T) {
	bad := res("aws_lb_listener", "https", map[string]ir.Value{
		"protocol": ks("HTTPS"), "ssl_policy": ks("ELBSecurityPolicy-TLS-1-2-2017-01"),
	})
	got := (tls12Ceiling{}).CheckAll([]ir.Resource{bad})
	if len(got) != 1 || got[0].Severity != ir.SeverityHigh {
		t.Fatalf("TLS 1.2 ceiling: want 1 high finding, got %+v", got)
	}
	good := res("aws_lb_listener", "https", map[string]ir.Value{
		"protocol": ks("HTTPS"), "ssl_policy": ks("ELBSecurityPolicy-TLS13-1-2-2021-06"),
	})
	if got := (tls12Ceiling{}).CheckAll([]ir.Resource{good}); len(got) != 0 {
		t.Fatalf("TLS13 policy: want 0 findings, got %d", len(got))
	}
	api := res("aws_api_gateway_domain_name", "api", map[string]ir.Value{
		"security_policy": ks("TLS_1_2"),
	})
	if got := (tls12Ceiling{}).CheckAll([]ir.Resource{api}); len(got) != 1 {
		t.Fatalf("API Gateway TLS_1_2: want 1 finding, got %d", len(got))
	}
}

func TestPQC003CertClassical(t *testing.T) {
	r := res("aws_acm_certificate", "cert", map[string]ir.Value{"key_algorithm": ks("RSA_2048")})
	if got := (certClassicalKey{}).Check(r); len(got) != 1 {
		t.Fatalf("RSA cert: want 1, got %d", len(got))
	}
	r.Attributes["key_algorithm"] = ku()
	if got := (certClassicalKey{}).Check(r); len(got) != 0 {
		t.Fatalf("unknown algorithm: want 0, got %d", len(got))
	}
}

func TestPQC004KMS(t *testing.T) {
	r := res("aws_kms_key", "signing", map[string]ir.Value{"customer_master_key_spec": ks("ECC_NIST_P256")})
	if got := (kmsClassicalAsymmetric{}).Check(r); len(got) != 1 {
		t.Fatalf("ECC KMS: want 1, got %d", len(got))
	}
	absent := res("aws_kms_key", "data", map[string]ir.Value{})
	if got := (kmsClassicalAsymmetric{}).Check(absent); len(got) != 0 {
		t.Fatalf("absent spec is symmetric default: want 0, got %d", len(got))
	}
	sym := res("aws_kms_key", "data", map[string]ir.Value{"customer_master_key_spec": ks("SYMMETRIC_DEFAULT")})
	if got := (kmsClassicalAsymmetric{}).Check(sym); len(got) != 0 {
		t.Fatalf("symmetric KMS: want 0, got %d", len(got))
	}
}

func TestPQC005SSH(t *testing.T) {
	key := res("aws_key_pair", "admin", map[string]ir.Value{"public_key": ks("ssh-rsa AAAAB3 example")})
	if got := (sshClassicalKex{}).Check(key); len(got) != 1 {
		t.Fatalf("ssh-rsa key pair: want 1, got %d", len(got))
	}
	ed := res("aws_key_pair", "admin", map[string]ir.Value{"public_key": ks("ssh-ed25519 AAAAC3 example")})
	if got := (sshClassicalKex{}).Check(ed); len(got) != 0 {
		t.Fatalf("ed25519 key pair: want 0, got %d", len(got))
	}
	inst := res("aws_instance", "web", map[string]ir.Value{
		"user_data": ks("#!/bin/bash\necho 'KexAlgorithms curve25519-sha256' >> /etc/ssh/sshd_config\n"),
	})
	if got := (sshClassicalKex{}).Check(inst); len(got) != 1 {
		t.Fatalf("classical KexAlgorithms pin: want 1, got %d", len(got))
	}
	hybrid := res("aws_instance", "web", map[string]ir.Value{
		"user_data": ks("KexAlgorithms sntrup761x25519-sha512,curve25519-sha256\n"),
	})
	if got := (sshClassicalKex{}).Check(hybrid); len(got) != 0 {
		t.Fatalf("hybrid KexAlgorithms: want 0, got %d", len(got))
	}
}

func TestPQC006VPN(t *testing.T) {
	r := res("aws_vpn_connection", "site", map[string]ir.Value{
		"tunnel1_phase1_dh_group_numbers": {Raw: []ir.Value{{Raw: float64(20), Known: true}}, Known: true},
	})
	got := (vpnClassicalDH{}).Check(r)
	if len(got) != 1 {
		t.Fatalf("VPN DH group: want 1, got %d", len(got))
	}
	if got[0].Evidence.Actual != "DH groups 20" {
		t.Errorf("actual = %q, want DH groups 20", got[0].Evidence.Actual)
	}
	absent := res("aws_vpn_connection", "site", map[string]ir.Value{})
	if got := (vpnClassicalDH{}).Check(absent); len(got) != 0 {
		t.Fatalf("absent DH groups: want 0, got %d", len(got))
	}
}

func TestPQC007Signer(t *testing.T) {
	r := res("aws_signer_signing_profile", "lambda", map[string]ir.Value{
		"platform_id": ks("AWSLambda-SHA384-ECDSA"),
	})
	if got := (signerClassical{}).Check(r); len(got) != 1 {
		t.Fatalf("ECDSA signer: want 1, got %d", len(got))
	}
}
