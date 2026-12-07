package sbom

import (
	"bytes"
	"encoding/json"
	"testing"
	"time"

	"aegis/internal/ir"
)

func licenseFixtureDeps() []ir.Dependency {
	return []ir.Dependency{
		{Kind: KindTerraformProvider, Name: "hashicorp/aws", Version: "5.0.0", Source: "hashicorp/aws"},
		{Kind: KindContainerImage, Name: "nginx", Version: "1.27", Source: "nginx:1.27"},
		{Kind: KindContainerImage, Name: "example/unknown-thing", Version: "9.9", Source: "example/unknown-thing:9.9"},
	}
}

func TestLicenseFor(t *testing.T) {
	cases := []struct {
		dep  ir.Dependency
		want string
	}{
		{ir.Dependency{Kind: KindTerraformProvider, Name: "hashicorp/aws", Source: "hashicorp/aws"}, "MPL-2.0"},
		{ir.Dependency{Kind: KindTerraformProvider, Name: "hashicorp/azurerm", Source: "hashicorp/azurerm"}, "MPL-2.0"},
		{ir.Dependency{Kind: KindContainerImage, Name: "nginx"}, "BSD-2-Clause"},
		{ir.Dependency{Kind: KindContainerImage, Name: "docker.io/library/nginx"}, "BSD-2-Clause"},
		{ir.Dependency{Kind: KindContainerImage, Name: "postgres"}, "PostgreSQL"},
		{ir.Dependency{Kind: KindContainerImage, Name: "redis"}, ""},
		{ir.Dependency{Kind: KindContainerImage, Name: "example/unknown-thing"}, ""},
		{ir.Dependency{Kind: KindTerraformModule, Name: "vpc", Source: "terraform-aws-modules/vpc/aws"}, ""},
	}
	for _, c := range cases {
		got := licenseFor(c.dep)
		if c.want == "" {
			if got != nil {
				t.Errorf("licenseFor(%+v) = %v, want nil", c.dep, got)
			}
			continue
		}
		if len(got) != 1 || got[0] != c.want {
			t.Errorf("licenseFor(%+v) = %v, want [%s]", c.dep, got, c.want)
		}
	}
}

func TestCycloneDXLicenses(t *testing.T) {
	var buf bytes.Buffer
	if err := WriteCycloneDX(&buf, "fixture", licenseFixtureDeps(), time.Unix(0, 0)); err != nil {
		t.Fatal(err)
	}
	var doc struct {
		Components []struct {
			Name     string `json:"name"`
			Licenses []struct {
				License struct {
					ID string `json:"id"`
				} `json:"license"`
			} `json:"licenses"`
		} `json:"components"`
	}
	if err := json.Unmarshal(buf.Bytes(), &doc); err != nil {
		t.Fatal(err)
	}
	byName := map[string][]string{}
	for _, c := range doc.Components {
		for _, l := range c.Licenses {
			byName[c.Name] = append(byName[c.Name], l.License.ID)
		}
	}
	if got := byName["hashicorp/aws"]; len(got) != 1 || got[0] != "MPL-2.0" {
		t.Errorf("hashicorp/aws licenses = %v, want [MPL-2.0]", got)
	}
	if got := byName["nginx"]; len(got) != 1 || got[0] != "BSD-2-Clause" {
		t.Errorf("nginx licenses = %v, want [BSD-2-Clause]", got)
	}
	if got, ok := byName["example/unknown-thing"]; ok {
		t.Errorf("unknown component licenses = %v, want none", got)
	}
}

func TestSPDXLicenses(t *testing.T) {
	var buf bytes.Buffer
	if err := WriteSPDX(&buf, "fixture", licenseFixtureDeps(), time.Unix(0, 0)); err != nil {
		t.Fatal(err)
	}
	var doc struct {
		Packages []struct {
			Name                 string   `json:"name"`
			LicenseConcluded     string   `json:"licenseConcluded"`
			LicenseInfoFromFiles []string `json:"licenseInfoFromFiles"`
		} `json:"packages"`
	}
	if err := json.Unmarshal(buf.Bytes(), &doc); err != nil {
		t.Fatal(err)
	}
	byName := map[string]int{}
	for i, p := range doc.Packages {
		byName[p.Name] = i
	}
	aws := doc.Packages[byName["hashicorp/aws"]]
	if aws.LicenseConcluded != "MPL-2.0" || len(aws.LicenseInfoFromFiles) != 1 || aws.LicenseInfoFromFiles[0] != "MPL-2.0" {
		t.Errorf("hashicorp/aws SPDX license = %q %v, want MPL-2.0", aws.LicenseConcluded, aws.LicenseInfoFromFiles)
	}
	nginx := doc.Packages[byName["nginx"]]
	if nginx.LicenseConcluded != "BSD-2-Clause" || len(nginx.LicenseInfoFromFiles) != 1 || nginx.LicenseInfoFromFiles[0] != "BSD-2-Clause" {
		t.Errorf("nginx SPDX license = %q %v, want BSD-2-Clause", nginx.LicenseConcluded, nginx.LicenseInfoFromFiles)
	}
	unknown := doc.Packages[byName["example/unknown-thing"]]
	if unknown.LicenseConcluded != "" || unknown.LicenseInfoFromFiles != nil {
		t.Errorf("unknown SPDX license = %q %v, want none", unknown.LicenseConcluded, unknown.LicenseInfoFromFiles)
	}
}
