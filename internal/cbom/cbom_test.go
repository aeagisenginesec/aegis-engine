package cbom

import (
	"strings"
	"testing"
	"time"

	"aegis/internal/ir"
)

func strVal(s string) ir.Value { return ir.Value{Raw: s, Known: true} }

func TestBuildClassifiesAndRedacts(t *testing.T) {
	resources := []ir.Resource{
		{Type: "aws_kms_key", Name: "main", Provider: "aws", Attributes: map[string]ir.Value{
			"customer_master_key_spec": strVal("RSA_4096"),
			"password":                 strVal("hunter2"),
		}},
		{Type: "aws_lb_listener", Name: "https", Provider: "aws", Attributes: map[string]ir.Value{
			"ssl_policy":      strVal("ELBSecurityPolicy-TLS13-1-2-2021-06"),
			"certificate_arn": {Ref: "aws_acm_certificate.cert.arn"},
		}},
		{Type: "kubernetes_manifest", Name: "cert", Attributes: map[string]ir.Value{
			"spec": {Raw: map[string]ir.Value{
				"private_key_algorithm": strVal("ECDSA"),
			}, Known: true},
		}},
		{Type: "aws_s3_bucket", Name: "data", Attributes: map[string]ir.Value{
			"encryption_algorithm": strVal("AES256"),
			"private_key":          strVal("-----BEGIN RSA PRIVATE KEY-----xyz"),
		}},
	}
	doc := Build("demo", resources, time.Unix(0, 0))
	if doc.Schema != "aegis-cbom/1" || doc.Summary["total"] != 5 {
		t.Fatalf("doc = %+v", doc)
	}
	if doc.Summary["classical-asymmetric"] != 2 {
		t.Errorf("classical = %d, want 2: %+v", doc.Summary["classical-asymmetric"], doc.Assets)
	}
	if doc.Summary["symmetric-or-hash"] != 1 || doc.Summary["tls-policy-review"] != 1 {
		t.Errorf("summary = %v", doc.Summary)
	}
	for _, a := range doc.Assets {
		if strings.Contains(a.Value, "hunter2") || strings.Contains(a.Value, "PRIVATE KEY") {
			t.Errorf("secret leaked in asset %+v", a)
		}
	}
}

func TestBuildEmptyAndPQCReady(t *testing.T) {
	doc := Build("empty", nil, time.Unix(0, 0))
	if doc.Summary["total"] != 0 || doc.Assets == nil {
		t.Fatalf("empty doc = %+v", doc)
	}
	if got := quantumRisk("ML-KEM-768 hybrid"); got != "pqc-ready" {
		t.Errorf("quantumRisk ML-KEM = %q", got)
	}
}
