package sbom

import (
	"strings"

	"aegis/internal/ir"
)

// Known-component license catalog.
//
// Doctrine: only well-known, stable upstream licenses are listed, as
// SPDX license identifiers. A component that is not in the catalog
// gets NO license entry in either SBOM format. Aegis never guesses a
// license: a missing license is an honest unknown that a downstream
// tool (FOSSA, for example) can flag, while a wrong license is a
// false compliance claim.
//
// Deliberately excluded: components whose licensing is contested,
// dual-licensed with a commercial option, or varies by distribution
// or version (redis, mongodb, elasticsearch, ubuntu, debian, alpine,
// HashiCorp BUSL products such as vault and terraform itself). Those
// stay unknown rather than risk a wrong assertion.

// providerLicenses maps a Terraform provider source address
// ("namespace/name", lowercased) to its SPDX license identifier.
// Every HashiCorp-published provider is MPL-2.0 and is handled by
// prefix in licenseFor instead of being listed one by one.
var providerLicenses = map[string]string{
	"cloudflare/cloudflare":     "MPL-2.0",
	"digitalocean/digitalocean": "MPL-2.0",
	"grafana/grafana":           "MPL-2.0",
	"integrations/github":       "MPL-2.0",
	"kreuzwerker/docker":        "MPL-2.0",
	"mongodb/mongodbatlas":      "MPL-2.0",
}

// imageLicenses maps a container image base name (last path segment,
// lowercased, so "docker.io/library/nginx" and "nginx" both match)
// to its SPDX license identifier.
var imageLicenses = map[string]string{
	"busybox":    "GPL-2.0-only",
	"caddy":      "Apache-2.0",
	"golang":     "BSD-3-Clause",
	"grafana":    "AGPL-3.0-only",
	"haproxy":    "GPL-2.0-only",
	"httpd":      "Apache-2.0",
	"jenkins":    "MIT",
	"mariadb":    "GPL-2.0-only",
	"memcached":  "BSD-3-Clause",
	"minio":      "AGPL-3.0-only",
	"mysql":      "GPL-2.0-only",
	"nextcloud":  "AGPL-3.0-only",
	"nginx":      "BSD-2-Clause",
	"node":       "MIT",
	"php":        "PHP-3.01",
	"postgres":   "PostgreSQL",
	"prometheus": "Apache-2.0",
	"python":     "PSF-2.0",
	"rabbitmq":   "MPL-2.0",
	"tomcat":     "Apache-2.0",
	"traefik":    "MIT",
	"wordpress":  "GPL-2.0-or-later",
}

// licenseFor returns the SPDX license identifiers known for a
// dependency, or nil when the component is not in the catalog.
// Callers must emit no license entry at all for nil.
func licenseFor(d ir.Dependency) []string {
	switch d.Kind {
	case KindTerraformProvider:
		addr := strings.ToLower(strings.TrimSpace(d.Source))
		if addr == "" {
			addr = strings.ToLower(strings.TrimSpace(d.Name))
		}
		if strings.HasPrefix(addr, "hashicorp/") {
			return []string{"MPL-2.0"}
		}
		if id, ok := providerLicenses[addr]; ok {
			return []string{id}
		}
	case KindContainerImage:
		base := strings.ToLower(strings.TrimSpace(d.Name))
		if i := strings.LastIndex(base, "/"); i >= 0 {
			base = base[i+1:]
		}
		if id, ok := imageLicenses[base]; ok {
			return []string{id}
		}
	}
	return nil
}
