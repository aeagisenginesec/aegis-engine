package main

import (
	"bytes"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// fossaFixture writes a minimal Terraform project with one provider
// dependency, so the generated CycloneDX SBOM has a component.
func fossaFixture(t *testing.T) string {
	t.Helper()
	dir := t.TempDir()
	tf := `terraform {
  required_providers {
    aws = {
      source  = "hashicorp/aws"
      version = "~> 5.0"
    }
  }
}
`
	if err := os.WriteFile(filepath.Join(dir, "main.tf"), []byte(tf), 0o644); err != nil {
		t.Fatal(err)
	}
	return dir
}

func TestScanFossaDryRun(t *testing.T) {
	t.Setenv("FOSSA_API_KEY", "")
	dir := fossaFixture(t)
	var stdout, stderr bytes.Buffer
	code := run([]string{"scan", dir, "--fossa", "--fossa-dry-run",
		"--fossa-project", "my-infra", "--fossa-revision", "rev-1"}, &stdout, &stderr)
	if code != 0 && code != 1 {
		t.Fatalf("dry-run exit = %d, want 0 or 1 (findings); stderr: %s", code, stderr.String())
	}
	out := stderr.String()
	for _, want := range []string{"fossa dry-run", "https://app.fossa.com", `"my-infra"`, `"rev-1"`, "components"} {
		if !strings.Contains(out, want) {
			t.Errorf("dry-run stderr missing %q; got: %s", want, out)
		}
	}
}

func TestScanFossaOptionsRequireFlag(t *testing.T) {
	dir := fossaFixture(t)
	var stdout, stderr bytes.Buffer
	code := run([]string{"scan", dir, "--fossa-project", "my-infra"}, &stdout, &stderr)
	if code != 2 {
		t.Fatalf("options without --fossa exit = %d, want 2; stderr: %s", code, stderr.String())
	}
	if !strings.Contains(stderr.String(), "require --fossa") {
		t.Errorf("expected usage error naming --fossa, got: %s", stderr.String())
	}
}

func TestScanFossaMissingTokenFailsFast(t *testing.T) {
	t.Setenv("FOSSA_API_KEY", "")
	dir := fossaFixture(t)
	var stdout, stderr bytes.Buffer
	code := run([]string{"scan", dir, "--fossa"}, &stdout, &stderr)
	if code != 2 {
		t.Fatalf("missing token exit = %d, want 2; stderr: %s", code, stderr.String())
	}
	if !strings.Contains(stderr.String(), "FOSSA_API_KEY") {
		t.Errorf("expected FOSSA_API_KEY hint, got: %s", stderr.String())
	}
}
