// Package cbom builds a cryptographic bill of materials from scanned
// resources: every algorithm, key, certificate and TLS setting named
// in IaC, classified for post-quantum migration planning.
//
// Honesty contract, same as the PQC rule pack: IaC rarely proves what
// a provider negotiates server-side. The CBOM is an inventory of what
// the code names, not proof of exploitability. Secret material is
// never emitted: values that look like private keys or credentials
// are redacted, and secret-bearing attribute names are skipped.
package cbom

import (
	"encoding/json"
	"fmt"
	"io"
	"sort"
	"strings"
	"time"

	"aegis/internal/ir"
	"aegis/internal/version"
)

// Asset is one cryptographic item named in IaC.
type Asset struct {
	Resource  string `json:"resource"`
	Type      string `json:"resource_type"`
	Provider  string `json:"provider,omitempty"`
	Attribute string `json:"attribute"`
	Value     string `json:"value"`
	Category  string `json:"category"`
	Quantum   string `json:"quantum_risk"`
	File      string `json:"file,omitempty"`
	Line      int    `json:"line,omitempty"`
}

// Document is the CBOM JSON envelope, schema aegis-cbom/1.
type Document struct {
	Schema      string         `json:"schema"`
	Tool        string         `json:"tool"`
	ToolVersion string         `json:"tool_version"`
	Target      string         `json:"target"`
	GeneratedAt string         `json:"generated_at"`
	Summary     map[string]int `json:"summary"`
	Assets      []Asset        `json:"assets"`
}

var cryptoKeyHints = []string{
	"algorithm", "key_spec", "key_type", "key_algorithm", "key_size",
	"ssl_policy", "tls", "cipher", "certificate", "cert_", "encryption",
	"kms", "signing", "signature", "hash", "curve", "protocol_version",
	"minimum_protocol", "security_policy", "key_usage", "private_key_algorithm",
}

var secretKeyHints = []string{"password", "passwd", "secret", "token", "private_key", "credential"}

// Build extracts crypto assets from resources, sorted deterministically.
func Build(target string, resources []ir.Resource, now time.Time) Document {
	var assets []Asset
	for _, r := range resources {
		walkAttrs(r, "", r.Attributes, &assets)
	}
	sort.Slice(assets, func(i, j int) bool {
		a, b := assets[i], assets[j]
		if a.Resource != b.Resource {
			return a.Resource < b.Resource
		}
		if a.Attribute != b.Attribute {
			return a.Attribute < b.Attribute
		}
		return a.Value < b.Value
	})
	if assets == nil {
		assets = []Asset{}
	}
	summary := map[string]int{"total": len(assets)}
	for _, a := range assets {
		summary[a.Quantum]++
		summary["category:"+a.Category]++
	}
	return Document{
		Schema:      "aegis-cbom/1",
		Tool:        "aegis",
		ToolVersion: version.Version,
		Target:      target,
		GeneratedAt: now.UTC().Format(time.RFC3339),
		Summary:     summary,
		Assets:      assets,
	}
}

// Write renders the CBOM as indented JSON.
func Write(w io.Writer, target string, resources []ir.Resource, now time.Time) error {
	enc := json.NewEncoder(w)
	enc.SetIndent("", "  ")
	return enc.Encode(Build(target, resources, now))
}

func walkAttrs(r ir.Resource, prefix string, attrs map[string]ir.Value, out *[]Asset) {
	keys := make([]string, 0, len(attrs))
	for k := range attrs {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	for _, k := range keys {
		v := attrs[k]
		path := k
		if prefix != "" {
			path = prefix + "." + k
		}
		lower := strings.ToLower(path)
		if m, known := v.AsMap(); known {
			walkAttrs(r, path, m, out)
			continue
		}
		if !isCryptoKey(lower) || isSecretKey(lower) {
			continue
		}
		s, known := v.AsString()
		if !known {
			if v.Ref != "" {
				s = "ref:" + v.Ref
			} else {
				continue
			}
		}
		s = redactValue(s)
		if s == "" {
			continue
		}
		*out = append(*out, Asset{
			Resource:  r.Address(),
			Type:      r.Type,
			Provider:  r.Provider,
			Attribute: path,
			Value:     s,
			Category:  category(lower, s),
			Quantum:   quantumRisk(s),
			File:      v.Span.File,
			Line:      v.Span.StartLine,
		})
	}
}

func isCryptoKey(lower string) bool {
	for _, h := range cryptoKeyHints {
		if strings.Contains(lower, h) {
			return true
		}
	}
	return false
}

func isSecretKey(lower string) bool {
	// private_key_algorithm names an algorithm, not key material.
	if strings.Contains(lower, "private_key_algorithm") {
		return false
	}
	for _, h := range secretKeyHints {
		if strings.Contains(lower, h) {
			return true
		}
	}
	return false
}

func redactValue(s string) string {
	upper := strings.ToUpper(s)
	if strings.Contains(upper, "PRIVATE KEY") || strings.Contains(upper, "BEGIN RSA") || strings.Contains(upper, "BEGIN EC") {
		return "[REDACTED]"
	}
	if len(s) > 200 {
		return s[:200] + "..."
	}
	return s
}

func category(lowerAttr, value string) string {
	switch {
	case strings.Contains(lowerAttr, "ssl") || strings.Contains(lowerAttr, "tls") || strings.Contains(lowerAttr, "cipher") || strings.Contains(lowerAttr, "protocol"):
		return "tls"
	case strings.Contains(lowerAttr, "cert"):
		return "certificate"
	case strings.Contains(lowerAttr, "kms") || strings.Contains(lowerAttr, "encryption"):
		return "encryption"
	case strings.Contains(lowerAttr, "sign"):
		return "signing"
	case strings.Contains(lowerAttr, "hash"):
		return "hash"
	default:
		return "key"
	}
}

// quantumRisk classifies a named algorithm or policy. Classical
// asymmetric crypto is migration-relevant, named PQC is ready, and
// symmetric or hash primitives are not Shor-vulnerable.
func quantumRisk(value string) string {
	u := strings.ToUpper(value)
	for _, pqc := range []string{"ML-KEM", "MLKEM", "KYBER", "ML-DSA", "MLDSA", "DILITHIUM", "SLH-DSA", "SPHINCS", "FALCON", "HYBRID"} {
		if strings.Contains(u, pqc) {
			return "pqc-ready"
		}
	}
	for _, classical := range []string{"RSA", "ECDSA", "ECDH", "ELLIPTIC", "ED25519", "ED448", "DSA", "DIFFIE", "X25519", "X448", "P-256", "P-384", "P-521", "SECP256", "SECP384", "ECC"} {
		if strings.Contains(u, classical) {
			return "classical-asymmetric"
		}
	}
	for _, sym := range []string{"AES", "CHACHA", "SHA-256", "SHA256", "SHA-384", "SHA-512", "HMAC"} {
		if strings.Contains(u, sym) {
			return "symmetric-or-hash"
		}
	}
	if strings.Contains(u, "TLS") || strings.Contains(u, "SSL") {
		return "tls-policy-review"
	}
	return "unclassified"
}

// SummaryLine is a one-line human summary for CLI stderr.
func SummaryLine(d Document) string {
	return fmt.Sprintf("CBOM (%d crypto assets, %d classical-asymmetric, %d pqc-ready)",
		d.Summary["total"], d.Summary["classical-asymmetric"], d.Summary["pqc-ready"])
}
